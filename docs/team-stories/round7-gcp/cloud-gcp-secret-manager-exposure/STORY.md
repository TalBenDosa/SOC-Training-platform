# cloud-gcp-secret-manager-exposure

Use case: Secret Manager Exposure. Stories: `cloud-gcp-portal-account-sweeps-secrets` (team, core),
`cloud-gcp-old-secret-version-enabled` (solo, core). Code: `src/app/(app)/dashboard/cloud-stories/round7-gcp.ts`.

## 1. Premise (team)

The customer support portal runs on a VM as the service account `support-portal`. It needs one secret, its session
key. The account was given `roles/secretmanager.secretAccessor` on the whole project, not on that one secret, so it
can read all 23. Someone who controls a process on the portal VM (how is in no log the SOC has) uses the VM's own
identity: lists the secrets and reads six of them one after another. One is `ledger-export-sa-key`, a service-account
key file kept as a secret. Minutes later the ledger export account authenticates with its key from an outside address
and reads finance exports.

What the analyst has to work out: the address is the portal's own, so address rules see nothing. The behaviour is the
signal (a list the application never makes, six secrets where it reads one, `latest` where it pins a version, curl
where it uses the client library), and one of the six secrets is itself a credential that then shows up outside.

## 2. Kill chain (team)

Minutes from the list call. Outside address authored `203.0.113.46` (re-drawn per render); `192.0.2.141` is the
portal VM's own external address and `192.0.2.139` the CI runners' NAT address (both the organization's).

| # | Min | What happens | ATT&CK | Source | Operation as logged | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|---|
| fp | -400 | Portal reads its session key at start | none | Cloud Audit Logs, Data Access | `...SecretManagerService.AccessSecretVersion`, `versions/4` | `support-portal@...` | portal VM | The account's normal use: one secret, a pinned version |
| fp | -200 to -199.6 | Nightly Terraform plan lists secrets and reads three (third read raises the alert) | none | Cloud Audit Logs, Data Access | `ListSecrets` (23), `AccessSecretVersion` x3 | `ci-pipeline@...` | CI runners | A burst of secret reads that is routine |
| fp | -160 | Nightly ledger export | none | Cloud Audit Logs, Data Access | `storage.objects.create` with `serviceAccountKeyName` | `svc-ledger-export@...` | CI runners | The export key's normal use and address |
| 1 | 0 | Lists every secret | T1526 Discovery | Cloud Audit Logs, Data Access | `ListSecrets`, 23 | `support-portal@...` | portal VM | The portal account asked for the list, with curl |
| 2 to 7 | 0.4 to 0.9 | Reads six secrets (third read raises the alert) | T1555.006 Credential Access | Cloud Audit Logs, Data Access | `AccessSecretVersion`, `versions/latest` | `support-portal@...` | portal VM | Which secrets are exposed: session key, CRM database, SMTP relay, partner SFTP, ledger export key, JWT signing key |
| 8 | 9 | The export account appears outside | T1078.004 Privilege Escalation | Cloud Audit Logs, Data Access | `storage.objects.list`, 331, same `serviceAccountKeyName` as the nightly job | `svc-ledger-export@...` | outside | A key that only the CI runners use is in use elsewhere |
| 9, 10 | 10, 10.5 | Reads two finance exports | T1530 Collection | Cloud Audit Logs, Data Access | `storage.objects.get` | `svc-ledger-export@...` | outside | Data left |

## 3. What is deliberately not logged

- How the process on the portal VM was taken over, and the VM's request to its metadata server for the account's
  access token. Neither is a Cloud API call.
- The secret values. `AccessSecretVersion` entries record who read which version, never the payload. That the secret
  `ledger-export-sa-key` contains the key later used outside is an inference from the name, the order and the key's
  first appearance at a new address; no row states it.
- Use of the other five secrets. A database password or an SMTP credential is used against systems outside Google
  Cloud's audit logs. The story does not show it, and the scope question (rotate all six) rests on the reads alone.
- Secret Manager Data Access audit logs are off by default. This project has them on; without them none of rows 1 to
  7 exists and the case starts at row 8.
- The project-level binding that makes the sweep possible is older than the window and is not shown; the six
  successful reads are its evidence.

## 4. The benign look-alikes

- The nightly Terraform plan: `ListSecrets` followed by three `AccessSecretVersion` calls on `latest` by one account
  inside a minute, raising the same alert as the attack. Same operations, same field set, three of the same secrets.
  Context: the CI account, the runners' address, the Terraform client, exactly the secrets the configuration declares.
- The portal's own start-up read: same principal and address as the attack, one secret, pinned version.
- The ledger export job: the same key the attack later uses, from its normal address.

## 5. Pivots

| Value | Rows |
|---|---|
| `support-portal@...` at the portal address | start-up look-alike, 1 to 7 |
| secret names `crm-db-password`, `smtp-relay-credentials`, `jwt-signing-key` | Terraform look-alike and rows 3, 4, 7 |
| secret `support-portal-session-key` | start-up look-alike (`versions/4`), row 2 (`versions/latest`) |
| service-account key name of `svc-ledger-export` | export look-alike, 8, 9, 10 |
| bucket `rs-finance-exports`, object `ledger/2026-11-27.csv.gz` | export look-alike (written), 9 (read) |
| outside address | 8, 9, 10 |

## 6. Roles in the team

- Tier-1: two alerts of one rule on one night. Closes the Terraform one, escalates the portal one: an application
  account that lists secrets and reads six with curl.
- Tier-2: lists exactly which secrets and versions were read, notices that one is a key file, and finds that key in
  use from an outside address.
- Tier-3: scope and limits. Six secrets must be treated as disclosed although only one is seen in use; the portal VM
  is where the caller sits; the outside reads total two objects.
- SOC Manager: asked to approve rotating six secrets, deleting the export key and taking the portal VM out of
  service. The hard call: rotating the CRM database password and the JWT signing key interrupts customer-facing
  services, and the month-end export runs on the key that has to be deleted.

## 7. The solo twin

`cloud-gcp-old-secret-version-enabled` takes a different path of the same class: an engineer's session after a sign-in
from a hosting address lists the versions of a database secret, enables a disabled older version, reads it and the
current one, and disables it again. Enable and disable are Admin Activity entries and are always logged; the reads
are Data Access entries. Look-alike: another engineer re-enabling an old version of a feature-flag key from the office
under a change. No shared person, address or secret with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- `s7t05` and `s7t10` stay marked as the rows the story's SIEM rule fires on (the answer key and the investigability gate read that), but the Team Training feed shows a raw audit record with no detection flag and no technique (`RAW_AUDIT_VENDORS` in `mitreVisible.ts`, applied in `buildTimeline`). The nightly Terraform plan remains the look-alike of the sweep.
- One call, one level: `ListSecrets` and `AccessSecretVersion` show their look-alike's level; `storage.objects.list`, `storage.objects.get` and `storage.objects.create` the ordinary level.
- No row was added. Team variant rows: 16.

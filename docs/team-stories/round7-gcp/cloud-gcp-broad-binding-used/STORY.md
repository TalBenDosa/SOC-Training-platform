# cloud-gcp-broad-binding-used

Use case: GCP IAM Misconfiguration, at a lower difficulty than the Owner-grant story. Stories:
`cloud-gcp-editor-for-agency-account` (team, foundation), `cloud-gcp-default-compute-account-editor` (solo,
foundation). Code: `src/app/(app)/dashboard/cloud-stories/round7-gcp.ts`.

## Why a basic role and not a public binding

The brief offered a basic (primitive) role or `allUsers` / `allAuthenticatedUsers` as the too-broad binding. Google
writes no audit entry for access through a public binding ("Publicly available resources that have the Identity and
Access Management policies allAuthenticatedUsers or allUsers don't generate audit logs"), so "found and used" could
not be shown for that path. A basic role granted to a named principal is used under that principal's own identity
and every call is logged.

## 1. Premise (team)

A marketing agency uploads campaign material to one bucket. Two weeks ago an administrator gave the agency's contact
the right role on that bucket, and then also `roles/editor` on the whole production project. Nothing was exploited to
get it; it was granted from the office with gcloud. Tonight the agency contact's account is used from a hosting
address: it lists the project's buckets, opens the payroll exports, reads two files, lists the service accounts and
creates a key for one. Whether the agency's account was taken over or the contact is acting on their own cannot be
told from these logs, and the response is the same.

## 2. Kill chain (team)

Minutes from the first call from the hosting address. Outside address authored `203.0.113.48` (re-drawn per render).
`198.51.100.77` is the agency's own office address.

| # | Min | What happens | ATT&CK | Source | Operation as logged | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|---|
| fp | -20200 | The intended grant: one bucket | none | Cloud Audit Logs, Admin Activity | `storage.setIamPermissions`, delta ADD `roles/storage.objectAdmin` | administrator's email | office | What the agency was meant to have |
| ctx | -20160 | The too-broad grant | none (the organization's own change, a baseline row: the root cause, not attacker activity) | Cloud Audit Logs, Admin Activity | `SetIamPolicy` on the project, delta ADD `roles/editor` for `user:<agency contact>` | administrator's email | office | An outside account can create and delete most resources in the project |
| fp | -1500 | The agency uploads a video | none | Cloud Audit Logs, Data Access | `storage.objects.create` | agency contact | agency office | The account's normal work and address |
| 1 | 0 | Lists every bucket (alert) | T1078.004 Initial Access | Cloud Audit Logs, Data Access | `storage.buckets.list`, 17 | agency contact | outside | The account is somewhere new and looking beyond its bucket |
| 2 | 2 | Lists the payroll exports | T1619 Discovery | Cloud Audit Logs, Data Access | `storage.objects.list`, 36 | agency contact | outside | A bucket the agency has no business in |
| 3, 4 | 3, 3.5 | Reads two payroll files | T1530 Collection | Cloud Audit Logs, Data Access | `storage.objects.get` | agency contact | outside | Personal data left |
| 5 | 6 | Lists service accounts | T1087.004 Discovery | Cloud Audit Logs, Data Access | `google.iam.admin.v1.ListServiceAccounts`, 14 | agency contact | outside | Looking for an identity to keep |
| 6 | 8 | Creates a service-account key | T1098.001 Persistence | Cloud Audit Logs, Admin Activity | `google.iam.admin.v1.CreateServiceAccountKey` | agency contact | outside | Access that survives removing the binding |

## 3. What is deliberately not logged

- Any sign-in of the agency contact. It is an account of another organization; its sign-ins are in that
  organization's logs, not here.
- Why the administrator added the project role. The change record covers the bucket only; the project grant has no
  ticket, which is itself a finding.
- Cloud Storage Data Access audit logs are off by default. This project has them on; without them rows 1 to 5 do not
  exist and the first visible event is the key creation.
- The key file itself: the creation entry names the key, never its private part.

## 4. The benign look-alike

The bucket-level grant forty minutes before the project-level one: the same administrator, the same office address,
the same client, the same member, the same binding-delta shape. One is what the contract says; the other gives the
same outside account most of the project. Only the resource and the role differ. The agency's own upload is the
second look-alike: same principal as the attack, its normal address and its own bucket.

## 5. Pivots

| Value | Rows |
|---|---|
| agency contact's account | both grants (as member), upload look-alike, 1 to 6 |
| administrator's account and office address | both grants |
| outside address | 1 to 6 |
| bucket `rs-payroll-exports` | 2, 3, 4 |
| bucket `rs-campaign-assets` | bucket grant, upload look-alike |

## 6. Roles in the team

- Tier-1: one alert, an outside-domain account listing all buckets from a new address. Escalates.
- Tier-2: asks why the account could do this at all and finds the project-level `roles/editor` grant next to the
  intended bucket grant.
- Tier-3: scope. Two payroll files read; a key created for `svc-campaign-sync`, which must be deleted separately;
  nothing else changed. Notes the limits: the agency's sign-ins are not available.
- SOC Manager: asked to approve removing the project binding and deleting the new key at once, and to decide whether
  the bucket binding goes too. The hard call: the winter campaign launches this week and the agency is mid-upload;
  payroll data of employees was read, which starts a privacy notification clock.

## 7. The solo twin

`cloud-gcp-default-compute-account-editor` takes a different path of the same class: the Compute Engine default
service account, which Google may grant the Editor role automatically, is the identity the batch VMs run as. It is
used from an outside address to list buckets and service accounts, read a Terraform state file and create a key for
the deployment account, which is then used. The binding is older than any log in the window; what the account is
allowed to do is the evidence. Look-alike: the batch job's own writes and listing. No shared person, address, bucket
or account with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- `d7t04` stays marked as the row the story's SIEM rule fires on (the answer key and the investigability gate read that), but the Team Training feed shows a raw audit record with no detection flag and no technique (`RAW_AUDIT_VENDORS` in `mitreVisible.ts`, applied in `buildTimeline`).
- New look-alike `d7t03b`: the agency lists its own bucket from its usual address (the benign twin of the listing `d7t05`).
- New look-alikes `d7t03c` and `d7t03d`: the infrastructure pipeline lists the service accounts and rotates the key of svc-web-metrics through Terraform from the CI runners' address (the benign twins of `d7t08` and of the key creation `d7t09`).
- One call, one level, for every operation the story shows on both sides.
- Team variant rows: 9 before, 12 now.

# ai-vertex-model-export: a tuned model taken out of Vertex AI (Google Cloud)

The first AI storyline on Google Cloud. Use case from the list: theft of a proprietary model (model extraction),
done here through the cloud control plane and storage rather than by querying an endpoint, because that is the
trail Cloud Audit Logs record by default.

## A. ai-vertex-impersonated-model-export (team, core, rocketstack / Google Cloud)

### 1. Premise

RocketStack's ML pipeline runs as the service account `vertex-pipeline`, which may export models from the Vertex
AI Model Registry: every week it exports the claims-router model to the release bucket. An ML engineer holds the
Service Account Token Creator role on that account to debug pipeline runs. One evening the engineer's session
appears from a hosting provider. It creates an access token for the pipeline account, lists the registry, exports
the tuned model to a staging bucket, reads the exported files and deletes one. Every one of those calls is logged
with the pipeline account as the principal; the engineer is named only in the delegation info.

### 2. Kill chain

| # | Step | ATT&CK | Source | Method | Principal as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 0a | (benign look-alike, 3 days earlier) token for the pipeline account | none | Cloud Audit Logs, data_access | `GenerateAccessToken` (`iamcredentials.googleapis.com`) | the engineer | office | the engineer does impersonate the account in normal work |
| 0b | (benign look-alike, 2 days earlier) weekly export | none | Cloud Audit Logs, activity | `google.cloud.aiplatform.v1.ModelService.ExportModel` | `vertex-pipeline`, no delegation | CI runners | what a normal export looks like: destination, caller, address |
| 1 | sign-in from outside | T1078.004 | Okta | user session start | the engineer | outside (hosting) | a new network for this person |
| 2 | token for the pipeline account | T1548.005 | Cloud Audit Logs, data_access | `GenerateAccessToken` | the engineer | outside | the session takes the pipeline account's rights |
| 3 | registry listed | T1526 | Cloud Audit Logs, data_access | `...ModelService.ListModels` | `vertex-pipeline` + delegation: engineer | outside | discovery under a borrowed identity |
| 4 | model exported | T1213 | Cloud Audit Logs, activity | `...ModelService.ExportModel` | `vertex-pipeline` + delegation | outside | the model's files now exist in a bucket |
| 5 | export directory listed | T1619 | Cloud Audit Logs, data_access | `storage.objects.list` | same | outside | the caller looks at what was written |
| 6-8 | three files read | T1530 | Cloud Audit Logs, data_access | `storage.objects.get` | same | outside | the model leaves |
| 9 | one file deleted | T1070 | Cloud Audit Logs, data_access | `storage.objects.delete` | same | outside | clean-up |

### 3. What is deliberately not logged

- Data Access audit logs are off by default except for BigQuery. This story states them as enabled for IAM
  (`GenerateAccessToken`), Vertex AI ADMIN_READ (`ListModels`) and Cloud Storage DATA_READ / DATA_WRITE. With the
  defaults, only row 4 (the export, Admin Activity, which cannot be disabled) would exist; a team that understands
  this sees why the export row is the one the detection hangs on.
- Online prediction calls against an endpoint (DATA_READ on Vertex AI) are not part of the story.
- The content of the files and what happened to them after the read.
- How the engineer's session was obtained: Okta shows a push approved from a new network, not why.

### 4. The benign look-alike

Two. Row 0b is the same `ExportModel` on the same model in the same field set; it differs by destination (the
release bucket), by address (the CI runners) and by having no delegation info. Row 0a is the same
`GenerateAccessToken` by the same person, from the office. Neither operation is suspicious by shape.

### 5. Pivots

- `authenticationInfo.serviceAccountDelegationInfo[].firstPartyPrincipal.principalEmail` (the engineer): rows 3 to 9;
  the same address is the `principalEmail` of rows 0a and 2 and the Okta actor.
- Outside address: Okta `client.ipAddress` and `requestMetadata.callerIp` of rows 2 to 9.
- Model resource name `.../models/4471829305561022464`: rows 0b and 4, and inside the object names of rows 6 to 9.
- Export destination `gs://rs-ml-staging/exports/` (row 4 request) to bucket `rs-ml-staging` (rows 5 to 9).
- Service account `vertex-pipeline`: resource of rows 0a and 2, principal of rows 0b and 3 to 9.

### 6. Roles

- Tier-1: an export of a model at night by the pipeline account from an address that is not the CI runners.
- Tier-2: read the delegation info: the pipeline account did not act alone; tie it to the token creation and the
  Okta sign-in from the same address; compare with the weekly export.
- Tier-3: scope. Which model, which files were read, what else that token touched (nothing outside Vertex AI and
  one bucket), and what a default logging configuration would have shown.
- SOC Manager: asked to approve suspending the engineer's sessions, removing the Token Creator binding on the
  pipeline account, and disabling the pipeline account. Hard call: disabling `vertex-pipeline` stops every
  scheduled training and release run, while the account itself was never compromised; the narrower action
  (revoke the person, remove the binding) leaves the pipeline running.

### 7. Solo twin: ai-vertex-notebook-key-artifact-read (solo, core, rocketstack)

Same technique, nothing else shared. A user-managed key of the research notebooks' service account `nb-research`
is used from an outside address. It lists the registry and is denied the export of two models (it lacks
`aiplatform.models.export`). It then reads one model's description and reads that model's files straight from the
training pipeline's artifact bucket, which the notebook account can read. The lesson is that the denied export
did not protect the model.

| # | Step | ATT&CK | Source | Method | Principal | Address |
|---|---|---|---|---|---|---|
| 0 | (benign look-alike) evaluation step reads the model file | none | data_access | `storage.objects.get` | `vertex-eval` | evaluation runners |
| 1 | key used from outside, registry listed | T1078.004 | data_access | `...ModelService.ListModels` | `nb-research` + key name | outside |
| 2, 3 | export denied on two models | T1213 | activity, status 7 | `...ModelService.ExportModel` | same | outside |
| 4 | model description read | T1526 | data_access | `...ModelService.GetModel` | same | outside |
| 5 | artifact bucket listed | T1619 | data_access | `storage.objects.list` | same | outside |
| 6-8 | three model files read | T1530 | data_access | `storage.objects.get` | same | outside |

Pivots: `serviceAccountKeyName` on every attack row; the outside address; model `7730164925048119296` on rows 2
and 4; bucket `rs-vertex-pipeline-root` on rows 0 and 5 to 8. Not logged: how the key left the notebook
environment, and the response of `GetModel` (the artifact path it returns).

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- `r7vx06` stays marked as the row the story's SIEM rule fires on (the answer key and the investigability gate read that), but the Team Training feed shows a raw audit record with no detection flag and no technique (`RAW_AUDIT_VENDORS` in `mitreVisible.ts`, applied in `buildTimeline`).
- New look-alike `r7vx01b`: the engineer's own use of the token from the office, a listing of the Model Registry as vertex-pipeline with her identity in the delegation info (the benign twin of the delegated calls from outside: the delegation info alone is not the attack).
- One call, one level, for every operation the story shows on both sides.
- The company's ordinary traffic now has Okta sign-ins built with the same emitter (a place, a carrier and an MFA factor on every one), and Cloud Audit Logs entries of people.
- Team variant rows: 11 before, 12 now.

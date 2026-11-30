# ai-vertex-model-export: verification

Rendered with `instantiateStory` on rocketstack and through `buildTeamTimeline` with the story pinned; the native
record of each row was read.

## Level 1, each log on its own

- Every Cloud Audit Logs row renders through `gcp_audit` as a `LogEntry` with an `AuditLog` protoPayload. The
  project id is re-homed to the company's (`rocketstack-prod-e16890`) in the log name, principals, resource names
  and labels.
- Log placement follows Google's Vertex AI page: `ExportModel` is Admin Activity (`%2Factivity`, `ADMIN_WRITE`,
  severity NOTICE); `ListModels` and `GetModel` are Data Access; `GenerateAccessToken` is an IAM Data Access
  entry on `iamcredentials.googleapis.com` with resource type `service_account`; object reads are `DATA_READ`
  and the delete is `DATA_WRITE`.
- The impersonated calls print `authenticationInfo.serviceAccountDelegationInfo[0].firstPartyPrincipal
  .principalEmail`, the shape of Google's own example. The solo twin's calls print `serviceAccountKeyName`.
- The denied exports print `authorizationInfo.granted: false`, `status.code: 7` and severity ERROR.
- Cloud Storage rows print the bucket label and `resourceLocation.currentLocations` in the region of the models
  (the module's default was us-central1; the rows now author the region).
- Flagged, see `evidence.json` `unverified`: the literal Vertex AI `methodName` strings are built from Google's
  service definition and the AuditLog definition, not copied from a sample entry; and the casing of the request
  body in the entry follows the REST documentation.

## Level 2, the logs as a story

**Can Tier-1 find the first sign, and is the look-alike a trap?** The detection row is the export. The same
export by the same principal exists two days earlier; without reading the delegation info, the caller address
and the destination, the two are the same event. The token creation also has an office twin.

**Can every step be proven, and do pivots match?** Yes: the engineer's address is the principal of the token
row, the delegation principal of every later row and the Okta actor; one outside address runs from Okta through
the last row; the export's destination prefix names the bucket the object rows read; the model id is in the
export's resource name and inside the object paths.

**Is the order physically possible?** Sign-in, token five minutes later, list, export, then a five-minute gap
(an export is a long-running operation) before the files are listed and read within seconds of each other, and
the delete four minutes later. A token is used only after it was created; files are read only after the export.

**Does any row contradict another?** No. One region for models and buckets per story; one principal shape per
identity (user, service account with delegation, service account with key).

**Is anything claimed that no row shows?** The description of the solo `GetModel` row says a model's description
names its Cloud Storage path; that is a fact about the API (Model.artifact_uri), not a claim about a logged
value, and the STORY file lists the response as not logged.

**Would the real product raise this alert?** No vendor finding is claimed. The detection is a SIEM rule on the
audit stream (the row is marked as the one the rule fires on), as in the round-6 Google Cloud stories. Security
Command Center findings are not authored: the `gcp_audit` module declines them.

## Reaching the story

A named organisation is offered the team variant only when its Environment has Google Cloud; the story has no
Azure or AWS row (no Sentinel alert), which the round test checks with a Google-Cloud-only environment.

## Team render

The story's rows as a team session shows them: `buildTeamTimeline` with the story pinned, rows found by
`answer.original_id`, each rendered with `nativeView(body, company, stackFor(company))`. One line per row: the
authored row id, the verdict the session scores, the native source, and the fields an analyst pivots on.

```
ai-vertex-impersonated-model-export on rocketstack (medium): 11 story rows of 11 authored, 96 rows in the session

- r7vx01 [benign] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=GenerateAccessToken | principalEmail=n.shapiro@rocketstack.io | callerIp=198.51.100.220 | resourceName=projects/-/serviceAccounts/vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com
- r7vx02 [benign] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Factivity | methodName=google.cloud.aiplatform.v1.ModelService.ExportModel | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | callerIp=192.0.2.139 | resourceName=projects/rocketstack-prod-e16890/locations/europe-west4/models/4471829305561022464 | outputUriPrefix=gs://rs-ml-release/claims-router/
- r7vx03 [tp] okta: eventType=user.session.start | alternateId=n.shapiro@rocketstack.io | ipAddress=203.0.113.244 | result=SUCCESS
- r7vx04 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=GenerateAccessToken | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/-/serviceAccounts/vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com
- r7vx05 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=google.cloud.aiplatform.v1.ModelService.ListModels | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/rocketstack-prod-e16890/locations/europe-west4
- r7vx06 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Factivity | methodName=google.cloud.aiplatform.v1.ModelService.ExportModel | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/rocketstack-prod-e16890/locations/europe-west4/models/4471829305561022464 | outputUriPrefix=gs://rs-ml-staging/exports/
- r7vx07 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=storage.objects.list | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/_/buckets/rs-ml-staging
- r7vx08 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=storage.objects.get | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/_/buckets/rs-ml-staging/objects/exports/model-4471829305561022464/tf-saved-model/2026-01-01T08:04:43.775213Z/saved_model.pb
- r7vx09 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=storage.objects.get | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/_/buckets/rs-ml-staging/objects/exports/model-4471829305561022464/tf-saved-model/2026-01-01T08:04:43.775213Z/variables/variables.data-00000-of-00001
- r7vx10 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=storage.objects.get | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/_/buckets/rs-ml-staging/objects/exports/model-4471829305561022464/tf-saved-model/2026-01-01T08:04:43.775213Z/environment.json
- r7vx11 [tp] gcp_audit: logName=projects/rocketstack-prod-e16890/logs/cloudaudit.googleapis.com%2Fdata_access | methodName=storage.objects.delete | principalEmail=vertex-pipeline@rocketstack-prod-e16890.iam.gserviceaccount.com | principalEmail=n.shapiro@rocketstack.io | callerIp=203.0.113.244 | resourceName=projects/_/buckets/rs-ml-staging/objects/exports/model-4471829305561022464/tf-saved-model/2026-01-01T08:04:43.775213Z/saved_model.pb
```

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.

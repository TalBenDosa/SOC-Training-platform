# ai-training-data-poisoning-azure: verification

Rendered with `instantiateStory` (nexacorp, medcore) and through `buildTeamTimeline` with the story pinned; the
native record of each row was read.

## Level 1, each log on its own

- Every Azure Machine Learning operation name was read in Microsoft's resource provider operations list, and the
  three that carry the story (data version write, datastore listSecrets, job write) were confirmed as Resource
  Manager calls (`management.azure.com`) in the REST reference. The Activity Log's Administrative category holds
  create, update, delete and action operations processed through Resource Manager, so these are recorded.
- The records render as `ActivityLog`: `operationName`, `resourceId` down to the child resource
  (`.../WORKSPACES/MLW-CLAIMS-PROD/DATA/CLAIMS-TRIAGE-TRAIN/VERSIONS/14`), `identity.authorization`, the caller's
  UPN claim and `callerIpAddress`. The shared `azureOp` helper drops the child path, so the round's local `aml()`
  helper appends it to the resource id and the authorization scope.
- The sign-in renders as an Entra `signIn` with `riskEventTypes_v2: ["unfamiliarFeatures"]`, an unmanaged Linux
  device and the outside address. The module prints `clientAppUsed: "Browser"` beside the Azure CLI user agent;
  that is the module's default for an interactive sign-in and is reported, not changed.
- Nothing is a resource log: no blob read or write, no `Aml*` table row. Those need diagnostic settings and have
  no native module; the story does not use them.

## Level 2, the logs as a story

**Can Tier-1 find the first sign, and is the look-alike a trap?** Yes. The Sentinel alert is Medium and the risky
sign-in is medium; both have to be read. The same `listSecrets` call by the same person exists three weeks
earlier from the office, and the same `data/versions/write` exists a week earlier by the pipeline account, in the
same field set. In the solo twin a colleague's datastore creation is the look-alike.

**Can every step be proven from rows, and do pivots match?** The caller UPN and the outside address are identical
on the sign-in, both Activity Log rows and the alert (checked after the engine redrew the address). Version
numbers appear in resource ids. What cannot be proven from logs is stated as such: the content of version 14 and
the input of the job. Two description sentences that claimed the pipeline "takes the latest version" were
rewritten to "the first run since version 14 was registered", which the rows do show.

**Is the order physically possible?** Sign-in, then the secret listing four minutes later, then the version write
seventeen minutes after that (time to upload files), the scheduled job two hours later, a model version about an
hour and a half after the job, the deployment a quarter of an hour later, the business report the next day.

**Does any row contradict another?** No. One workspace, one resource group, one subscription per company; the
pipeline account always calls from the same address.

**Is anything claimed that no row shows?** Minute counts ("17 minutes after") were removed from descriptions,
because the engine re-times rows. The ticket's "about three times as often" is the reporter's statement inside a
ticket, not a count of rows.

**Would the real product raise this alert?** Neither Defender for Cloud alert reference read in this run lists an
alert for a data asset version write, so no vendor alert is claimed. The detection is the SOC's own Sentinel
scheduled rule and is presented as one. The Entra risk detection `unfamiliarFeatures` is Microsoft's own.

## Limits stated to the reviewer

- The pipeline identity is authored as a service account with a UPN. A real pipeline usually runs as a service
  principal or managed identity, whose Activity Log claims are `appid` and an object id. The module supports
  that shape; the shared helper does not author it. Reported as a follow-up, not hidden.

## Team render

The story's rows as a team session shows them: `buildTeamTimeline` with the story pinned, rows found by
`answer.original_id`, each rendered with `nativeView(body, company, stackFor(company))`. One line per row: the
authored row id, the verdict the session scores, the native source, and the fields an analyst pivots on.

```
ai-aml-data-version-outside on nexacorp (hard): 11 story rows of 11 authored, 216 rows in the session

- r7dp01 [benign] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/DATASTORES/LISTSECRETS/ACTION | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/DATASTORES/CLAIMSDATA | callerIpAddress=192.0.2.150
- r7dp02 [benign] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/DATA/VERSIONS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/DATA/CLAIMS-TRIAGE-TRAIN/VERSIONS/13 | callerIpAddress=203.0.113.94
- r7dp03 [benign] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/JOBS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/JOBS/CLAIMS-TRIAGE-WEEKLY-2026W47 | callerIpAddress=203.0.113.94
- r7dp04 [tp] entra: userPrincipalName=l.ferreira@nexacorp.com | appDisplayName=Microsoft Azure CLI | ipAddress=198.51.100.247 | riskLevelDuringSignIn=medium | riskEventTypes_v2=["unfamiliarFeatures"] | countryOrRegion=RO
- r7dp05 [tp] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/DATASTORES/LISTSECRETS/ACTION | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/DATASTORES/CLAIMSDATA | callerIpAddress=198.51.100.247
- r7dp06 [tp] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/DATA/VERSIONS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/DATA/CLAIMS-TRIAGE-TRAIN/VERSIONS/14 | callerIpAddress=198.51.100.247
- r7dp07 [tp] sentinel_alert: AlertName=Azure ML training data asset version registered by a user account after a datastore secret listing | AlertSeverity=Medium | CompromisedEntity=l.ferreira@nexacorp.com | Entities=[{"$id":"2","Type":"account","Name":"l.ferreira","UPNSuffix":"nexacorp.com","AadUserId":"5be4df32-e1c2-4a1b-99e9-1f84ab1a7b48"},{"$id":"3","Type":"ip","Address":"198.51.100.247"}]
- r7dp08 [tp] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/JOBS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/JOBS/CLAIMS-TRIAGE-WEEKLY-2026W48 | callerIpAddress=203.0.113.94
- r7dp09 [tp] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MODELS/VERSIONS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/MODELS/CLAIMS-TRIAGE/VERSIONS/31 | callerIpAddress=203.0.113.94
- r7dp10 [tp] azure_activity: operationName=MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/ONLINEENDPOINTS/DEPLOYMENTS/WRITE | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-ML-PROD/PROVIDERS/MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/MLW-CLAIMS-PROD/ONLINEENDPOINTS/CLAIMS-TRIAGE-EP/DEPLOYMENTS/BLUE | callerIpAddress=203.0.113.94
- r7dp11 [tp] servicenow: number=INC0093377 | state=1 | short_description=Claims triage: fast-track rate for one repair partner tripled since the new model version
```

Also rendered: ai-aml-data-version-outside on medcore (hard): 11 story rows of 11 authored, 129 rows in the session. Same rows, operations and pivots; the people, tenant ids and outside
addresses are that company's own.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.

# ai-training-data-poisoning-azure: training data changed on the Azure Machine Learning control plane

A different incident from `ai-training-data-poisoning-aws` (an insider overwrites one S3 object an hour before a
Bedrock fine-tune, proven by S3 data events and the endpoint). Here nothing is overwritten and no file write is
logged: a new version of a data asset is registered, and the organisation's own pipeline does the rest.

## A. ai-aml-data-version-outside (team, advanced, Azure)

### 1. Premise

The claims team retrains a triage model every week in an Azure Machine Learning workspace. The pipeline account
registers the week's version of the data asset `claims-triage-train`, creates the training job, registers the
model and updates the online deployment. One night a data scientist's account signs in to the Azure CLI from an
address in another country, lists the secrets of the workspace's datastore (the storage credential that can write
training files), and registers version 14 of the data asset itself. Hours later the weekly run trains, registers
model version 31 and deploys it. A day later claims operations report that one repair partner's claims are
fast-tracked three times as often.

### 2. Kill chain

| # | Step | ATT&CK | Source | Operation | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 0a | (benign look-alike, three weeks earlier) datastore secrets listed | none | Activity Log | `MICROSOFT.MACHINELEARNINGSERVICES/WORKSPACES/DATASTORES/LISTSECRETS/ACTION` | the data scientist's UPN | office | this person does read the secret in normal work |
| 0b | (benign look-alike, last week) data version registered | none | Activity Log | `.../WORKSPACES/DATA/VERSIONS/WRITE` (version 13) | `svc-mlops` UPN | pipeline agents | who normally registers versions, and from where |
| 0c | (benign, last week) training job | none | Activity Log | `.../WORKSPACES/JOBS/WRITE` | `svc-mlops` | pipeline agents | the weekly cadence |
| 1 | sign-in from outside | T1078.004 | Entra ID sign-in | sign-in to Microsoft Azure CLI | the data scientist | outside | unmanaged device, new country, risk medium |
| 2 | datastore secrets listed | T1555.006 | Activity Log | `.../DATASTORES/LISTSECRETS/ACTION` | the data scientist | outside | the storage credential is now in the caller's hands |
| 3 | new data asset version | T1565.001 | Activity Log | `.../DATA/VERSIONS/WRITE` (version 14) | the data scientist | outside | a version not registered by the pipeline |
| 4 | SIEM detection | T1565.001 | Sentinel | scheduled analytic | n/a | outside | rows 2 and 3 joined |
| 5 | weekly training run | T1565.001 | Activity Log | `.../JOBS/WRITE` | `svc-mlops` | pipeline agents | the first run after version 14 |
| 6 | model registered | T1565.001 | Activity Log | `.../MODELS/VERSIONS/WRITE` (version 31) | `svc-mlops` | pipeline agents | the artefact that may carry the change |
| 7 | deployment updated | T1565.001 | Activity Log | `.../ONLINEENDPOINTS/DEPLOYMENTS/WRITE` | `svc-mlops` | pipeline agents | production now serves it |
| 8 | business report | T1565.001 | ServiceNow | `incident` INC0093377 | claims operations | n/a | the effect, in business terms |

### 3. What is deliberately not logged

- The upload of files with the datastore credential. Blob operations are storage resource logs, which are not
  collected until a diagnostic setting routes them; this organisation has none on the ML storage account (and the
  platform has no native module for them). No row claims a file was written.
- What version 14 points to, and which data version the training job read. The Activity Log records that the
  write and the job happened, by whom and from where, not the request body. Tier-3 has to read both from the
  workspace itself; the story text says only "the first run since version 14 was registered".
- Reads: listing data assets, models or jobs are GET calls and are not in the Activity Log.
- How the session was obtained. The sign-in shows MFA satisfied; nothing shows a phish or a token theft.

### 4. The benign look-alike

Two, each the same operation in the same field shape as an attack row. Row 0a: the same person listing the same
datastore's secrets, from the office three weeks earlier. Row 0b: the registration of version 13 by the pipeline
account. Tonight's rows differ by context only: the caller address, the hour, and for the version write the fact
that a person and not the pipeline account is the caller. Rows 5 to 7 are the opposite trap: ordinary pipeline
rows, from the usual account and address, that are part of the incident.

### 5. Pivots

- Caller UPN of the data scientist: sign-in, rows 2 and 3, the Sentinel alert.
- Outside address: sign-in `ipAddress`, Activity Log `callerIpAddress` on rows 2 and 3, the alert's IP entity.
- Workspace resource id `.../WORKSPACES/MLW-CLAIMS-PROD`: every Activity Log row.
- Data asset `claims-triage-train`: version 13 (row 0b) and version 14 (row 3, the alert).
- Pipeline account `svc-mlops` and its address: rows 0b, 0c, 5, 6, 7.
- Model version 31: row 6 and the incident text.

### 6. Roles

- Tier-1: a Medium Sentinel alert and a medium-risk sign-in at night; the same two operations exist as benign
  rows, so the address and the caller have to be compared.
- Tier-2: establish that the session is outside the company, that the secret listing gives write access to the
  training store, and that version 14 is the first one not registered by the pipeline account.
- Tier-3: scope and time line: which job ran after version 14, which model version it produced, whether that
  version is deployed, and which model version is the last one trained before (the rollback target).
- SOC Manager: asked to approve rolling the endpoint back to the previous model version, archiving version 14,
  and rotating the storage credential behind the datastore. Hard call: the rollback discards a week of legitimate
  improvement on evidence that is still circumstantial (the content of version 14 is not in any log), and rotating
  the storage key stops every pipeline that uses the datastore until it is re-registered.

### 7. Solo twin: ai-aml-datastore-manual-retrain (solo, core, nexacorp)

Same technique, nothing else shared. An ML engineer whose offboarding is in progress works from the office, in
working hours, with his own account: he adds a datastore to the vendor-risk workspace, registers a new version of
the training data asset, creates a training job by hand, registers the resulting model version and deletes the
datastore. The nightly release then deploys the latest model. There is no outside address and no risky sign-in;
the analyst has to see that every step was done by a person where the pipeline account normally acts, and that
the datastore lived for the length of one training run.

| # | Step | ATT&CK | Source | Operation | Actor | Address |
|---|---|---|---|---|---|---|
| 0a | (benign look-alike) a colleague adds a datastore | none | Activity Log | `.../DATASTORES/WRITE` | colleague | office |
| 0b | (benign) monthly training job | none | Activity Log | `.../JOBS/WRITE` | `svc-risk-train` | pipeline agents |
| 1 | offboarding request | none | ServiceNow | `sc_req_item` RITM0047731 | requester | n/a |
| 2 | datastore added | T1565.001 | Activity Log | `.../DATASTORES/WRITE` | the engineer | office |
| 3 | data version 22 registered | T1565.001 | Activity Log | `.../DATA/VERSIONS/WRITE` | the engineer | office |
| 4 | job created by hand | T1565.001 | Activity Log | `.../JOBS/WRITE` | the engineer | office |
| 5 | model version 12 registered | T1565.001 | Activity Log | `.../MODELS/VERSIONS/WRITE` | the engineer | office |
| 6 | datastore deleted | T1070 | Activity Log | `.../DATASTORES/DELETE` | the engineer | office |
| 7 | SIEM detection | T1565.001 | Sentinel | scheduled analytic | n/a | office |
| 8 | nightly release | T1565.001 | Activity Log | `.../ONLINEENDPOINTS/DEPLOYMENTS/WRITE` | `svc-risk-train` | pipeline agents |

Pivots: the engineer's UPN on rows 2 to 7; datastore `tmpeval` on rows 2 and 6; model `vendor-risk` version 12 on
rows 5 and 7. Not logged: where the new datastore pointed and what the data version contained.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- The sign-in `r7dp04` no longer authors a country code key no other sign-in has; the emitter derives the code from the country.
- One call, one level: the datastore secret listing, the data version write and the job write show their look-alike's level.
- The company's ordinary traffic now has portal sign-ins built with the same emitter (with a place and an MFA method), so the story's sign-in is not the only one in that shape.
- The incident ticket `r7dp11` stays an attack row on purpose: it is a user's report of the effect, not an approval.
- No row was added. Team variant rows: 11.

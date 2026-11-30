# ai-model-api-abuse: unauthorised use of a paid model endpoint

Two Team Training variants, one per cloud. No new solo variant: the solo pool already holds this technique on both
clouds (`ai-llmjacking-bedrock`, `ai-aoai-key-capacity-abuse`), and neither is reused here.

## A. ai-bedrock-api-key-outside-use (team, advanced, AWS)

### 1. Premise

An ML platform engineer generated a long-term Amazon Bedrock API key for a claims summary proof of concept, under
an approved change. Generating such a key in the console creates an IAM user named `BedrockAPIKey-k7qd`, attaches
`AmazonBedrockLimitedAccess` and issues a service-specific credential. Three weeks later the key is used from two
outside addresses. Whoever holds it wants free inference on the company's bill: they look at what the account
offers, check whether invocations are logged, try to delete that logging and to reach a larger model, then stream
from a model the demo never used until the account's quota is exhausted and the demo itself is throttled.

### 2. Kill chain

| # | Step | ATT&CK | Source | Operation | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 0a | (benign, 19 days earlier) key's IAM user created | none | CloudTrail | `CreateUser` | AssumedRole `AWSReservedSSO_MLPlatformEngineer_...` / the engineer | office | who created the user named like a Bedrock API key |
| 0b | (benign) policy attached | none | CloudTrail | `AttachUserPolicy` | same session | office | the user holds `AmazonBedrockLimitedAccess` |
| 0c | (benign) key issued | none | CloudTrail | `CreateServiceSpecificCredential` | same session | office | a Bedrock credential, 30 days |
| 0d | (benign) the change | none | ServiceNow | `change_request` CHG0081172 | the engineer | n/a | the purpose, the model and where the demo runs |
| 0e | (benign look-alike) the demo's own call | none | CloudTrail | `InvokeModelWithResponseStream` | IAMUser `BedrockAPIKey-k7qd` | office | what normal use of this key looks like |
| 1 | key used from outside, model catalogue listed | T1078.004 | CloudTrail | `ListFoundationModels` | IAMUser `BedrockAPIKey-k7qd` | outside 1 | a new address and a generic HTTP client |
| 2 | logging configuration read | T1526 | CloudTrail | `GetModelInvocationLoggingConfiguration` | same | outside 1 | the caller cares whether prompts are logged |
| 3 | tries to delete the logging configuration | T1685.002 | CloudTrail | `DeleteModelInvocationLoggingConfiguration`, `AccessDenied` | same | outside 1 | intent to hide; the key's policy does not allow it |
| 4 | probes a model the account has not enabled | T1526 | CloudTrail | `InvokeModel`, `AccessDenied` | same | outside 1 | probing for what works |
| 5 | streams from a model the demo never used | T1496.004 | CloudTrail | `InvokeModelWithResponseStream` | same | outside 1 | successful use on the company's bill |
| 6 | same from a second address | T1496.004 | CloudTrail | `InvokeModelWithResponseStream` | same | outside 2 | the key is shared or proxied |
| 7 | vendor detection | T1496.004 | GuardDuty | `Impact:IAMUser/AnomalousModelInvocation` | `accessKeyDetails.userName` | outside 1 | the product's own, low-severity finding |
| 8 | quota exhausted | T1496.004 | CloudTrail | `InvokeModelWithResponseStream`, `ThrottlingException` | same | outside 2 | the volume reached the account limit |
| 9 | the demo itself is throttled | T1496.004 | CloudTrail | `InvokeModelWithResponseStream`, `ThrottlingException` | same user | office | business impact on the legitimate caller |
| 10 | the owner's ticket | T1496.004 | ServiceNow | `incident` INC0093310 | the engineer | n/a | the impact as the business reports it |

### 3. What is deliberately not logged

- How the key left the company. Nothing in AWS records a key being copied; the story does not claim a cause.
- Prompts, completions and token counts. They live in Bedrock model invocation logs, which this organisation does
  not deliver to the SIEM (and the platform has no native module for them). CloudTrail has no prompt text.
- The stream-completion `AwsServiceEvent` that carries token counts is real but not authored: the count of
  invocations comes from the GuardDuty finding instead.
- The key value: API keys are passed in the Authorization header and are not logged.

The story stays investigable because Bedrock records `InvokeModel` and `InvokeModelWithResponseStream` as
CloudTrail management events with identity, address, user agent, model and error.

### 4. The benign look-alike

Row 0e: the demo service calling `InvokeModelWithResponseStream` with the same key, the same IAM user and the same
`callWithBearerToken` marker. The attack rows 5 and 6 have the same field set. The difference is context only: the
office address against two outside addresses, the service's SDK client against a generic HTTP client, the model
named in the change against another one, an afternoon against the middle of the night. Row 9 is the trap in the
other direction: a failed call from the office that is the victim, not the intruder.

### 5. Pivots

- IAM user name `BedrockAPIKey-k7qd`: creation rows 0a to 0c (`requestParameters.userName`), the change text, every
  use row (`userIdentity.userName`) and the GuardDuty finding (`accessKeyDetails.userName`).
- `additionalEventData.callWithBearerToken: true`: every call made with the key, benign and not.
- Outside address 1: rows 1 to 5 and the GuardDuty finding. Outside address 2: rows 6 and 8.
- Model id: the change and row 0e and 9 name one model; rows 5, 6, 8 and the finding's `modelDetails` name another.
- The engineer's Identity Center session (one access key id) across rows 0a to 0c.

### 6. Roles

- Tier-1: the GuardDuty finding is Low; the first thing to notice is an IAM user that is not a person calling
  Bedrock from an address the account has never seen, and two AccessDenied results in a minute.
- Tier-2: establish that the user is a Bedrock API key, find its creation and its change, separate the demo's own
  calls from the outside ones by address, client and model.
- Tier-3: scope. The key's policy and the bearer token confine it to Bedrock; confirm there are no IAM, STS or S3
  calls by this user, that the logging configuration was not changed, and that both outside addresses are one
  activity.
- SOC Manager: asked to approve deactivating the credential (UpdateServiceSpecificCredential, Inactive) or deleting
  the user. The hard call: the same key runs a customer demo this afternoon, so cutting it now breaks the demo
  unless a new key is issued and deployed first; leaving it burns quota and money in the meantime.

### 7. Solo twin

None built (see the top of this file).

## B. ai-aoai-pilot-key-night-use (team, foundation, Azure)

### 1. Premise

An innovation-lab pilot left an Azure OpenAI account (`aoai-labs-neu`) with key authentication and no owner looking
at it. In the middle of the night its deployment is called from hosting-provider addresses with very large
requests, until the rate limit is hit. The team never sees a theft: only use. The evening before, an approved
load test on the production account raised the same Defender for Cloud alert.

### 2. Kill chain

| # | Step | ATT&CK | Source | Operation | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 0a | (benign, six weeks earlier) keys listed | none | Activity Log | `MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION` | the pilot owner's UPN | office | who holds the key legitimately |
| 0b | (benign) last normal use | none | Azure OpenAI | `ChatCompletions_Create` 200 | none (`objectId` empty) | office range, masked | normal size, daytime, office |
| 0c | (benign) the load-test change | none | ServiceNow | `change_request` CHG0081204 | requester | n/a | account, deployment, window, ceiling |
| 0d | (benign look-alike) throttled call on production | none | Azure OpenAI | `ChatCompletions_Create` 429 | `objectId` of the app's managed identity | app egress, masked | a 429 with an identity behind it |
| 0e | (benign look-alike) same alert on production | none | Defender for Cloud | `AI.Azure_DOWVolumeAnomaly` | n/a | app egress | the alert that looks like the attack |
| 1 | first outside call with the key | T1496.004 | Azure OpenAI | `ChatCompletions_Create` 200, streaming | none (`objectId` empty) | outside 1, masked | no identity, a very large request, at night |
| 2 | vendor detection | T1078.004 | Defender for Cloud | `AI.Azure_AccessAnomaly` | n/a | outside 1, full | the full address behind the masked one |
| 3 | more calls | T1496.004 | Azure OpenAI | `ChatCompletions_Create` 200 | none | outside 1 | repetition |
| 4, 5 | calls from a second range | T1496.004 | Azure OpenAI | `ChatCompletions_Create` 200 | none | outside 2 | a second network on the same key |
| 6 | rate limit | T1496.004 | Azure OpenAI | `ChatCompletions_Create` 429 | none | outside 2 | the deployment is saturated |
| 7 | vendor detection | T1496.004 | Defender for Cloud | `AI.Azure_DOWVolumeAnomaly` | n/a | outside 2, full | volume against the account's history |
| 8 | SIEM correlation | T1496.004 | Sentinel | scheduled analytic | n/a | both | the two alerts and the missing identity together |

### 3. What is deliberately not logged

- The theft of the key. The only key listing in the Activity Log is the owner's own; a key copied out of a config
  file leaves no Azure record.
- Which of the two account keys was used: the resource log does not say.
- Prompt and completion text, token counts and the end user: not in the RequestResponse log. Size is the signal.
- The full caller address: the resource log masks the last octet; only the Defender for Cloud alert has it.

### 4. The benign look-alike

Rows 0d and 0e: the load test on the production account produces a 429 and the same "Suspected wallet attack -
volume anomaly" alert, in the same field shape. It is benign because the caller is the claims app's own address
with its managed identity (`objectId` filled) inside the window the change record announces. The attack's calls
have an empty `objectId` and addresses the account never saw.

### 5. Pivots

- Resource `aoai-labs-neu` and deployment `gpt-4o-labs`: every attack row, both alerts and the Sentinel alert.
- Masked caller `a.b.c.***` in the resource log to the full `Client IP address` of the alert raised minutes later.
- `objectId`: empty on every call to the pilot account (key authentication); filled on the production look-alike.
- The two outside addresses in the Sentinel alert's custom details are the ones in the two Defender alerts.

### 6. Roles

- Tier-1: two Medium alerts on an account nobody talks about, at night; tell them from last evening's alert.
- Tier-2: key authentication, so there is no account to disable; map the masked callers to the alert addresses;
  compare request sizes with the account's last normal call.
- Tier-3: scope. Only the pilot account is called from those ranges; the production account is not.
- SOC Manager: asked to approve regenerating both keys of the pilot account or disabling key authentication on it.
  The hard part is small but real: regenerating breaks whatever still uses the key, nobody can say what that is at
  night, and disabling local authentication can take hours to take effect.

### 7. Solo twin

None built (see the top of this file).

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- Bedrock (`ai-bedrock-api-key-outside-use`): a CloudTrail record carries an address and no place, so the console location block that two outside rows had is gone; the GuardDuty finding carries the place in its own `remoteIpDetails` (`placeOutsideCallers`), as in the AWS round. `InvokeModelWithResponseStream` shows one level on every row (the look-alike's).
- Azure OpenAI (`ai-aoai-pilot-key-night-use`): the look-alike Defender for Cloud alert `r7ap04` now carries the technique and tactic its alert type carries (an alert product tags its alerts whatever their cause). `ChatCompletions_Create` is informational on every row. The feed now carries ordinary Azure OpenAI calls of the company's own assistant, with a caller object id.
- The address a Sentinel alert shows follows its rule's entity mapping: allowed in the check as the product's own behaviour.
- The incident ticket `r7ba15` stays an attack row on purpose: it is a user's report of the effect, not an approval.
- No row was added. Team variant rows: 15 and 13.

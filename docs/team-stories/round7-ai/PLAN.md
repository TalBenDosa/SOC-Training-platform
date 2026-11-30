# Round 7, AI services: build plan

Batch: AI-service storylines for Team Training. Branch `feat/team-cloud-round7-ai`, file
`src/app/(app)/dashboard/ai-stories/round7-ai.ts`, export `AI_ROUND7_STORIES`.

## 1. What the catalog already holds (team pool only)

Read: `attackStories.ts` (registry, `EXCLUDED_STORIES`, `TEAM_ASSIGNED`), `ai-stories/*`, `cloud-stories/round6-*`.

| Use case | Team pool today | Verdict |
|---|---|---|
| Prompt injection, model extraction, RAG leakage, agent tool abuse, insecure integrations | `ai-portal-assistant-injection-*`, `ai-model-extraction-*`, `ai-rag-*`, `ai-ticket-triage-agent-injection`, `ai-mcp-*` and others | covered, nothing built |
| AI API abuse (unauthorised use of a paid model endpoint) | AWS: none (`ai-llmjacking-bedrock` is solo). Azure: only `ai-assistant-commit-key-leak-azure` (advanced, nexacorp only, the story is the agent's public push; two Azure OpenAI rows) | missing on AWS, partly on Azure: build |
| Training data poisoning on Azure | `ai-training-data-poisoning-aws` only (an insider overwrites an S3 object before a Bedrock fine-tune) | missing: build |
| Any AI story on Google Cloud (Vertex AI) | none in either engine | missing: build |

`EXCLUDED_STORIES` holds four cryptocurrency or duplicate stories and `ai-bedrock-key-abuse`, with the comment
"same incident as ai-llmjacking-bedrock (leaked CI AKIA, the Sysdig Bedrock sequence), which is the fuller story".
So the removed story was a duplicate of the leaked CI access key incident. Nothing here rebuilds it: the new AWS
story has no CI key, no access key at all, and a different sequence.

## 2. Families to build

### ai-model-api-abuse (two Team Training variants, no new solo story)

The solo pool already has this technique on both clouds (`ai-llmjacking-bedrock`, `ai-aoai-key-capacity-abuse`); a
third solo story would repeat them. The family therefore has two team variants, one per cloud, so that an AWS
organisation and an Azure organisation can both select it. `pickInFamilies` never deals two variants of one family
in a shift.

- **ai-bedrock-api-key-outside-use** (team, advanced, AWS shops: rocketstack, globallogis, quantumbank). A
  long-term Amazon Bedrock API key, created three weeks earlier for an approved proof of concept, is used from
  outside addresses. The key belongs to no person: it is a service-specific credential of an IAM user named
  `BedrockAPIKey-xxxx`, and every call with it is marked `additionalEventData.callWithBearerToken`. The caller
  lists models, reads the invocation-logging configuration, is denied when it tries to delete that configuration
  and to reach a model the account has no access to, then streams from a larger model until the quota throttles.
  The analyst has to work out that the "user" is a key, find who created it and for what, separate the proof of
  concept's own calls from the outside ones, and establish that the key cannot leave Bedrock.
  Sources: CloudTrail (native), GuardDuty AI Protection (native), ServiceNow (native).
  Bedrock model invocation logs have no native module. Decision: not built for this story. Bedrock records
  InvokeModel and InvokeModelWithResponseStream as CloudTrail management events, so every pivot the analyst needs
  (identity, address, user agent, model, error) is in CloudTrail; the invocation log would add prompts and token
  counts, which the story states are not available (invocation logging is not delivered to the SIEM).
- **ai-aoai-pilot-key-night-use** (team, foundation, Azure shops: nexacorp, medcore). The key of a forgotten pilot
  Azure OpenAI account is used at night from addresses that are not the company's. Nothing shows the theft; the
  team sees use only. The analyst has to notice that the calls carry no identity (key authentication, empty
  `objectId`), join the masked caller address of the resource log to the full address in the Defender for Cloud
  alert, and tell this from the approved load test on the production account that raises the same alert.
  Sources: Azure OpenAI resource logs (native), Defender for Cloud AI alerts (native), Azure Activity Log
  (native), Sentinel alert (native).

### ai-training-data-poisoning-azure (team + solo)

- **team, advanced, Azure shops**: the training set is not overwritten. A new version of an Azure Machine Learning
  data asset is registered from an outside address after the datastore's secrets are listed; the weekly retraining
  job takes "latest", a model version is registered from it and deployed. Storage data-plane logs are off (the
  Azure default), so the upload of the new files is not logged: the story is proven on the control plane.
  Sources: Entra ID sign-in, Azure Activity Log, Sentinel, ServiceNow (all native).
- **solo twin, core, nexacorp**: a different person, entry and resource; premise in the family's STORY.md.

No native module is needed. `StorageBlobLogs` rows exist in an older story as legacy raw blocks; this family does
not use them (a sibling run may build that module, and the story is honest without it).

### ai-vertex-model-export (team + solo)

- **team, core, rocketstack / Google Cloud**: a contractor account that may impersonate the ML pipeline service
  account does so from an outside address, exports a tuned model from the Vertex AI Model Registry into a staging
  bucket and reads the exported files. `models.export` is an Admin Activity operation (always logged);
  `GenerateAccessToken`, `models.list` and Cloud Storage object reads are Data Access entries, stated as enabled.
  Online prediction calls are not part of the story and would only be logged with DATA_READ enabled.
- **solo twin, core, rocketstack**: a different identity and plot; premise in the family's STORY.md.

GCP has no emitter. The `g()` helper of `cloud-stories/round6-gcp.ts` is file-local (not exported), so a minimal
copy lives in `round7-ai.ts`; nothing is imported from the round-6 file.

## 3. Data sources

| Source | Emitter | Native module | Card |
|---|---|---|---|
| AWS CloudTrail | `cloudTrailEvent` | `aws_cloudtrail` | cloud-aws-cloudtrail.md |
| AWS GuardDuty | `guardDutyFinding` | `aws_guardduty` | cloud-aws-guardduty.md |
| Azure OpenAI RequestResponse | `azureOpenAiRequest` | `azure_openai` | cloud-azure-ai-storage.md |
| Defender for Cloud AI alerts | `defenderAiAlert` | `azure_activity` (DefenderAlert) | cloud-azure-activity.md |
| Azure Activity Log | `azureActivity`, `azureOp` | `azure_activity` | cloud-azure-activity.md |
| Entra ID sign-in | `entraSignIn` | `entra` | idp-entra-id.md |
| Google Cloud Audit Logs | none (local `g()`) | `gcp_audit` | cloud-gcp-audit.md |
| Sentinel alert, ServiceNow | `sentinel`, `ticket` (wave4-shared) | `sentinel_alert`, `servicenow` | siem-sentinel-securityalert.md, itsm-servicenow.md |
| Bedrock model invocation log | `bedrockInvocation` | none (legacy raw block) | none: not used |

## 4. How an exercise admin reaches each story

| Story | Live-SOC company | Named organisation (Environment) |
|---|---|---|
| ai-bedrock-api-key-outside-use | rocketstack, globallogis, quantumbank | platform `aws` |
| ai-aoai-pilot-key-night-use | nexacorp, medcore | platform `azure` (default) |
| ai-training-data-poisoning-azure team variant | nexacorp, medcore | platform `azure` (default) |
| ai-vertex-model-export team variant | rocketstack | platform `gcp` |

All are in the "AI & LLM attacks" group (id prefix `ai-`). Difficulty: foundation is drawn by easy and medium
shifts, core by medium, advanced by hard.

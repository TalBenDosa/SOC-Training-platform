# ai-model-api-abuse: verification

Rendered with `instantiateStory` on every listed company and through `buildTeamTimeline` with the story pinned
(rocketstack hard, nexacorp easy); the native record of each row was read.

## Level 1, each log on its own

Every row is in `evidence.json` with the document that names its operation. Findings while reading the records:

- CloudTrail rows render as `aws_cloudtrail` records: `eventSource` `bedrock.amazonaws.com` or `iam.amazonaws.com`,
  `managementEvent: true`, `eventCategory: Management`. `InvokeModel*` rows carry `requestParameters.modelId`.
  The module derives `tlsDetails.clientProvidedHostHeader` as `bedrock.<region>.amazonaws.com` for every Bedrock
  call; AWS's sample shows `bedrock-runtime.<region>.amazonaws.com` for model invocations. The story does not
  author the header (that would pin a region); the difference is reported as a module follow-up.
- The module did not carry `additionalEventData.callWithBearerToken`: without it the story's central marker was
  absent from the record. A two-line pass-through was added to `aws_cloudtrail.ts`; the nine key rows now print
  `"additionalEventData":{"callWithBearerToken":true}`.
- Failed calls carry `errorCode` (and `errorMessage` where a source gives the text); successful ones do not.
- GuardDuty: type, title and severity 2 (Low) are verbatim from the AI Protection page; `resource.modelDetails`
  names the abused model; `accessKeyDetails.userName` is the key's IAM user.
- Azure OpenAI rows render as RequestResponse records: caller masked, `objectId` empty on key calls and filled on
  the production look-alike, `streamType` Streaming on the long calls.
- Defender for Cloud alerts: display name, `alertType`, severity and intent come from the alert reference.
- Not verified, see `evidence.json` `unverified`: whether a bearer-token call prints `accessKeyId` (the module
  prints one for every IAM user), and the exact request-parameter key of the service name.

## Level 2, the logs as a story

**Can Tier-1 find the first sign without the answer, and is the look-alike a trap?**
AWS: yes. The first sign is an IAM user that is not a person calling Bedrock from a new address, then two
AccessDenied results; the only alert is Low severity, so it has to be read, not sorted. The look-alike (the demo's
own streaming call) has the same user, operation, marker and field set. The last CloudTrail row is a second trap:
a failed call from the office that belongs to the victim.
Azure: yes. Two Medium alerts on the pilot account at night. The same alert fired the evening before on the
production account, in the same shape; only the identity (`objectId`), the address and the change record separate
them.

**Can every step be proven from rows, and do the pivots match?**
Yes. The key user's name is identical in the creation rows, the change, every use row and the finding. The outside
addresses of the CloudTrail rows are the finding's `remoteIpDetails`. On Azure the masked caller of each resource
log row is the first three octets of the alert's `Client IP address`, and the Sentinel alert's custom details list
the two alert addresses. Checked on the rendered output after the engine redrew the outside addresses.

**Is the order physically possible?**
Yes. The key is created 19 days before it is used; the demo uses it two days before; the outside calls come in
seconds of each other at first (a script) and then for over an hour; throttling follows volume; the demo fails
when it starts in the morning; the ticket follows it. On Azure the listing of keys precedes all use, the load test
is the evening before, alerts follow the calls they describe.

**Does any row contradict another?**
No contradiction found. One identity has one ARN; one outside address per phase; the region is us-east-1 on all
three AWS companies.

**Is anything claimed that no row shows?**
Removed during this pass: request counts on the Azure alerts and "since 02:12" style clock times (the engine
re-times rows). Remaining count: the GuardDuty finding's own `service.count`, which is the product's field.
The fp explanations no longer cite change numbers, because the engine turns a cited approval into a second ticket
with the same number; each change is an authored ServiceNow row instead.

**Would the real product raise this alert, with this wording?**
GuardDuty AI Protection documents exactly this trigger (a new address, a new user agent, a model the identity
never invoked) for `Impact:IAMUser/AnomalousModelInvocation`. `DefenseEvasion:IAMUser/BedrockLoggingDisabled` is
deliberately not raised: the delete call was denied. Defender for Cloud documents both Azure alerts for changes in
IP range and for volume against history. The Sentinel alert is this SOC's own scheduled rule and is presented as
one.

## Engine behaviour found while rendering (not caused by this change)

On medcore, whose endpoint product is SentinelOne, the brand swap rewrites "Defender for Cloud" to "SentinelOne
Singularity for Cloud" in descriptions and in the alert's `productName`. The existing `ai-model-extraction-azure`
renders the same way on medcore, so this predates the round; it is reported, not fixed here.

## Team render

The story's rows as a team session shows them: `buildTeamTimeline` with the story pinned, rows found by
`answer.original_id`, each rendered with `nativeView(body, company, stackFor(company))`. One line per row: the
authored row id, the verdict the session scores, the native source, and the fields an analyst pivots on.

```
ai-bedrock-api-key-outside-use on rocketstack (hard): 15 story rows of 15 authored, 115 rows in the session

- r7ba01 [benign] aws_cloudtrail: eventName=CreateUser | type=AssumedRole | arn=arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_MLPlatformEngineer_5d1c83a7e20f4b96/t.niv@rocketstack.io | sourceIPAddress=198.51.100.220 | awsRegion=us-east-1 | userName=BedrockAPIKey-k7qd
- r7ba02 [benign] aws_cloudtrail: eventName=AttachUserPolicy | type=AssumedRole | arn=arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_MLPlatformEngineer_5d1c83a7e20f4b96/t.niv@rocketstack.io | sourceIPAddress=198.51.100.220 | awsRegion=us-east-1 | userName=BedrockAPIKey-k7qd
- r7ba03 [benign] aws_cloudtrail: eventName=CreateServiceSpecificCredential | type=AssumedRole | arn=arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_MLPlatformEngineer_5d1c83a7e20f4b96/t.niv@rocketstack.io | sourceIPAddress=198.51.100.220 | awsRegion=us-east-1 | userName=BedrockAPIKey-k7qd
- r7ba04 [benign] servicenow: number=CHG0081172 | state=3 | short_description=Claims summary proof of concept: Bedrock API key for the demo service, 30 days
- r7ba05 [benign] aws_cloudtrail: eventName=InvokeModelWithResponseStream | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.220 | awsRegion=us-east-1 | modelId=anthropic.claude-3-haiku-20240307-v1:0 | callWithBearerToken=true
- r7ba06 [tp] aws_cloudtrail: eventName=ListFoundationModels | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.169 | awsRegion=us-east-1 | callWithBearerToken=true
- r7ba07 [tp] aws_cloudtrail: eventName=GetModelInvocationLoggingConfiguration | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.169 | awsRegion=us-east-1 | callWithBearerToken=true
- r7ba08 [tp] aws_cloudtrail: eventName=DeleteModelInvocationLoggingConfiguration | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.169 | awsRegion=us-east-1 | errorCode=AccessDenied | callWithBearerToken=true
- r7ba09 [tp] aws_cloudtrail: eventName=InvokeModel | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.169 | awsRegion=us-east-1 | modelId=anthropic.claude-3-opus-20240229-v1:0 | errorCode=AccessDenied | callWithBearerToken=true
- r7ba10 [tp] aws_cloudtrail: eventName=InvokeModelWithResponseStream | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.169 | awsRegion=us-east-1 | modelId=anthropic.claude-3-sonnet-20240229-v1:0 | callWithBearerToken=true
- r7ba11 [tp] aws_cloudtrail: eventName=InvokeModelWithResponseStream | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=203.0.113.191 | awsRegion=us-east-1 | modelId=anthropic.claude-3-sonnet-20240229-v1:0 | callWithBearerToken=true
- r7ba12 [tp] aws_guardduty: type=Impact:IAMUser/AnomalousModelInvocation | severity=2 | userName=BedrockAPIKey-k7qd | ipAddressV4=198.51.100.169 | modelId=anthropic.claude-3-sonnet-20240229-v1:0
- r7ba13 [tp] aws_cloudtrail: eventName=InvokeModelWithResponseStream | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=203.0.113.191 | awsRegion=us-east-1 | modelId=anthropic.claude-3-sonnet-20240229-v1:0 | errorCode=ThrottlingException | callWithBearerToken=true
- r7ba14 [tp] aws_cloudtrail: eventName=InvokeModelWithResponseStream | type=IAMUser | userName=BedrockAPIKey-k7qd | arn=arn:aws:iam::677005474693:user/BedrockAPIKey-k7qd | sourceIPAddress=198.51.100.220 | awsRegion=us-east-1 | modelId=anthropic.claude-3-haiku-20240307-v1:0 | errorCode=ThrottlingException | callWithBearerToken=true
- r7ba15 [tp] servicenow: number=INC0093310 | state=1 | short_description=Claims summary demo returns throttling errors on every request; customer demo due today
```

Also rendered: ai-bedrock-api-key-outside-use on globallogis (hard): 15 story rows of 15 authored, 127 rows in the session. Same rows, operations and pivots; the people, tenant ids and outside
addresses are that company's own.

Also rendered: ai-bedrock-api-key-outside-use on quantumbank (hard): 15 story rows of 15 authored, 134 rows in the session. Same rows, operations and pivots; the people, tenant ids and outside
addresses are that company's own.

```
ai-aoai-pilot-key-night-use on nexacorp (easy): 13 story rows of 13 authored, 103 rows in the session

- r7ap01 [benign] azure_activity: operationName=MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | callerIpAddress=192.0.2.150
- r7ap02 [benign] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=200 | callerIpAddress=192.0.2.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028514414020000,"requestLength":2840,"responseTime":639028514430220000,"responseLength":1310,"objectId":"","streamType":"NonStreaming","modelDeploymentName":"gpt-4o-l...
- r7ap02b [benign] servicenow: number=CHG0081204 | state=-1 | short_description=Load test of the claims assistant before the renewal season, one announced window
- r7ap03 [benign] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-CLAIMS-PROD/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-CLAIMS-WEU | resultSignature=429 | callerIpAddress=203.0.113.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028515037480000,"requestLength":3120,"responseTime":639028515037790000,"responseLength":296,"objectId":"5c1e7a94-2b60-4d3f-8e15-9a7c04d2b6f1","streamType":"NonStreami...
- r7ap04 [fp] azure_activity: alertDisplayName=Suspected wallet attack - volume anomaly | alertType=AI.Azure_DOWVolumeAnomaly | severity=Medium | Client IP address=203.0.113.72
- r7ap05 [tp] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=200 | callerIpAddress=198.51.100.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028515463240000,"requestLength":47912,"responseTime":639028515679360000,"responseLength":3804,"objectId":"","streamType":"Streaming","modelDeploymentName":"gpt-4o-lab...
- r7ap06 [tp] azure_activity: alertDisplayName=Access anomaly in AI resource | alertType=AI.Azure_AccessAnomaly | severity=Medium | Client IP address=198.51.100.162
- r7ap07 [tp] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=200 | callerIpAddress=198.51.100.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028515964750000,"requestLength":51640,"responseTime":639028516182150000,"responseLength":4112,"objectId":"","streamType":"Streaming","modelDeploymentName":"gpt-4o-lab...
- r7ap08 [tp] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=200 | callerIpAddress=192.0.2.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028516103860000,"requestLength":49208,"responseTime":639028516323940000,"responseLength":3960,"objectId":"","streamType":"Streaming","modelDeploymentName":"gpt-4o-lab...
- r7ap09 [tp] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=200 | callerIpAddress=192.0.2.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028516428920000,"requestLength":52774,"responseTime":639028516648660000,"responseLength":4406,"objectId":"","streamType":"Streaming","modelDeploymentName":"gpt-4o-lab...
- r7ap10 [tp] azure_openai: operationName=ChatCompletions_Create | resourceId=/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-INNOVATION-LAB/PROVIDERS/MICROSOFT.COGNITIVESERVICES/ACCOUNTS/AOAI-LABS-NEU | resultSignature=429 | callerIpAddress=192.0.2.*** | properties={"apiName":"Azure OpenAI API version 2025-01-01-preview","requestTime":639028516940830000,"requestLength":50116,"responseTime":639028516941110000,"responseLength":297,"objectId":"","streamType":"NonStreaming","modelDeploymentName":"gpt-4o-l...
- r7ap11 [tp] azure_activity: alertDisplayName=Suspected wallet attack - volume anomaly | alertType=AI.Azure_DOWVolumeAnomaly | severity=Medium | Client IP address=192.0.2.223
- r7ap12 [tp] sentinel_alert: AlertName=Azure OpenAI account with two AI alerts and key-authenticated calls from new networks | AlertSeverity=High | CompromisedEntity=aoai-labs-neu | Entities=[{"$id":"3","Type":"ip","Address":"192.0.2.223"}]
```

Also rendered: ai-aoai-pilot-key-night-use on medcore (easy): 13 story rows of 13 authored, 112 rows in the session. Same rows, operations and pivots; the people, tenant ids and outside
addresses are that company's own.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.

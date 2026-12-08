import type { RoomExperience } from "./types";

// "Operation Other Half" for the "llm-api-access-monitoring" room.
// Script: docs/campaign/111-llm-api-access-monitoring.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Brightwater Health Tech and Imani Okafor, as in the readings and graded tasks.
// Signature mechanic: the Both Halves trace, which walks one model call from the gateway row to the
// gateway's token table to the cloud audit record, with decoys that share two of the three pairing keys.
// Game mix: hunt + intercept + rush, plus reader x2, trace, queue and sequence (field work).
// Lab data differs from the graded tasks. The trace follows the internal tool Code Assist
// (sub-code-assist) on Amazon Nova Pro on 6 November, gateway to cloud; the graded tasks name Visit Notes
// (la2) and Triage Chat (f1) on Claude Sonnet 4, cloud to gateway. The record-reading lab is a Secrets
// Manager call by a role session, never a Bedrock call (la1). The rush teaches the plane split on S3,
// Lambda, DynamoDB, IAM, KMS and Secrets Manager, never on Bedrock invocation or Bedrock logging (q1,
// q2); Bedrock's event category appears only as labeled data in the record reader's fieldNote. The queue's benign alert is an on-call smoke test confirmed through Verify, not a change ticket
// for an evaluation role (ac1); its other alerts are a rule misfire and an orphaned user key. The hunt
// counts gpt-4o requests per application; the graded query sums tokens (qf1). The logging-switch lab
// blocks trail, event-selector, retention and Azure diagnostic changes; the Bedrock invocation logging
// operations of the graded case are never shown (ac2). The sequence orders the triage of a trail-change
// rule, not the gateway rule (o1).

const ACCOUNT = "480216593307";

export const LLM_API_ACCESS_MONITORING: RoomExperience = {
  roomId: "llm-api-access-monitoring",
  codename: "Operation Other Half",
  theme: "otherhalf",
  handler: { name: "Imani Okafor", role: "Platform Lead, Brightwater Health Tech" },
  briefing: [
    "Brightwater Health Tech. Two patient products and one internal tool send thousands of model calls a day, and no person types a single one.",
    "Every call leaves two records: one at the company's AI gateway, one in the cloud audit trail. Neither tells the whole story alone.",
    "This week a dashboard doubled overnight, a call turned up that the gateway never saw, and someone touched a logging switch.",
    "Imani Okafor wants an analyst who can put the two halves of a call back together.",
  ],
  mission: "Learn which plane a cloud operation lives on, read an audit record field by field, walk one call from the gateway to the audit trail, triage calls that skipped the gateway, count calls the right way, and catch the logging switch.",
  estimate: "~50 min",
  look: { primary: "#c4b5fd", secondary: "#5eead4", warn: "#fb7185" },
  scene: "facilityotherhalf",
  layout: "facility",
  stations: [
    {
      id: "audit",
      label: "The Audit Record",
      topic: "Control plane and data plane · management and data events · the CloudTrail fields · what the record leaves out",
      tagline: "What the cloud wrote down",
      building: "archive",
      taskIds: ["llmapi-r1", "llmapi-q1", "llmapi-la1", "llmapi-q2"],
    },
    {
      id: "gateway",
      label: "The Gateway Row",
      topic: "The AI gateway · subscriptions and keys · the two gateway tables · pairing a gateway row with an audit record",
      tagline: "The same call, one step earlier",
      building: "factory",
      taskIds: ["llmapi-r2", "llmapi-la2", "llmapi-m1"],
    },
    {
      id: "outside",
      label: "Outside the Gateway",
      topic: "The gateway rule · true positive, benign true positive and false positive",
      tagline: "A call nobody routed",
      building: "emergency",
      taskIds: ["llmapi-ac1"],
    },
    {
      id: "volume",
      label: "How Much",
      topic: "Token tables · rate limits · streaming events · the triage order",
      tagline: "Count calls, not records",
      building: "lab",
      taskIds: ["llmapi-r3", "llmapi-qf1", "llmapi-o1"],
    },
    {
      id: "switch",
      label: "The Switch",
      topic: "Invocation logging · pairing under pressure · streaming counts",
      tagline: "Who turned off the record?",
      building: "control",
      taskIds: ["llmapi-ac2", "llmapi-f1", "llmapi-q3"],
      boss: true,
    },
  ],
  personas: {
    "llmapi-q1": { name: "Imani Okafor", role: "Platform Lead", line: "Before you search, tell me which half of the cloud that change lives in." },
    "llmapi-la1": { name: "Imani Okafor", role: "Platform Lead", line: "Read what the record says. Then read what it can't say." },
    "llmapi-q2": { name: "Imani Okafor", role: "Platform Lead", line: "Someone on the team thinks our trail is blind. Are they right?" },
    "llmapi-la2": { name: "Imani Okafor", role: "Platform Lead", line: "Same call, other side. What does this row add?" },
    "llmapi-m1": { name: "Imani Okafor", role: "Platform Lead", line: "Six questions, six fields. Put each where it lives." },
    "llmapi-ac1": { name: "Imani Okafor", role: "Platform Lead", line: "The gateway rule fired. Work it through before you call it." },
    "llmapi-qf1": { name: "Imani Okafor", role: "Platform Lead", line: "I want the ranking before the finance meeting." },
    "llmapi-o1": { name: "Imani Okafor", role: "Platform Lead", line: "Walk me through it in the order you would really work it." },
    "llmapi-ac2": { name: "Imani Okafor", role: "Platform Lead", line: "A setting changed late at night. Tell me what it means." },
    "llmapi-f1": { name: "Imani Okafor", role: "Platform Lead", line: "One audit record, five gateway rows. Which one is its other half?" },
    "llmapi-q3": { name: "Imani Okafor", role: "Platform Lead", line: "The dashboard says twice as many calls. The gateway disagrees." },
  },
  briefings: {
    // ── Reading 1: two planes, one audit record ──
    "llmapi-r1": [
      {
        kind: "rush",
        title: "Logged Out of the Box?",
        teaches: "Telling control-plane operations (management events, logged by a default trail) from data-plane operations (data events, logged only after you add a selector). It practices the first half of the reading. On the job it tells you, before you search, whether the trail can hold the event at all.",
        hints: [
          "Ask whether the operation manages a resource (creates, changes, deletes, grants) or uses what is inside it (reads an object, runs a function, fetches an item).",
          "Object reads and writes in S3, item reads and writes in DynamoDB, and Lambda Invoke are the classic data events. Watch the services that break the pattern: some operations that use a resource are still management events.",
        ],
        primer: {
          title: "Two planes, two kinds of event",
          points: [
            "The **control plane** manages resources: create, configure, delete, grant. CloudTrail calls these **management events** and a default trail records them.",
            "The **data plane** uses resources: read an object, run a function. CloudTrail calls these **data events**, and a trail records them only after you add a data event selector.",
            "Not every \"use\" is a data event. Some services log their use operations as management events, so they are in a default trail anyway. Read the service before you assume.",
          ],
          example: {
            label: "Worked example (not in the game)",
            lines: [
              "`ecr:CreateRepository`: makes a new resource. Control plane, management event, logged by default.",
              "`sqs:SendMessage`: puts a message into an existing queue. Data plane, data event, needs a selector.",
            ],
          },
        },
        prompt: "Imani's quick test for every new analyst. Each card is one AWS operation. Call it fast: would Brightwater's trail, which records management events only, already hold it? Wrong calls explain themselves.",
        seconds: 75,
        target: 10,
        trueLabel: "Logged by default",
        falseLabel: "Needs a selector",
        cards: [
          { id: "c1", text: "s3:GetObject on the visit audio bucket", answer: false, why: "Reading an object uses the bucket. S3 object operations are data events, so a management-only trail never sees them." },
          { id: "c2", text: "s3:CreateBucket for a new archive", answer: true, why: "Creating a bucket manages a resource. Management event, recorded by default." },
          { id: "c3", text: "lambda:Invoke on the appointment reminder", answer: false, why: "Running a function is data-plane work. Lambda Invoke is a data event and needs a selector." },
          { id: "c4", text: "lambda:UpdateFunctionConfiguration on the appointment reminder", answer: true, why: "Changing a function's settings manages it. Management event." },
          { id: "c5", text: "dynamodb:GetItem on the clinic directory table", answer: false, why: "Reading one item uses the table. DynamoDB item operations are data events." },
          { id: "c6", text: "dynamodb:CreateTable for a new ledger", answer: true, why: "Creating a table is control-plane work. Management event." },
          { id: "c7", text: "iam:CreateAccessKey for a service user", answer: true, why: "Every IAM change is a management event. A new long-term key is one of the first things to look for." },
          { id: "c8", text: "s3:PutObject of a scanned referral letter", answer: false, why: "Writing an object uses the bucket. Data event." },
          { id: "c9", text: "kms:Decrypt by the notes service", answer: true, why: "It uses a key, yet AWS KMS logs its cryptographic operations as management events. A default trail holds them, which is why they are often the noisiest rows in it." },
          { id: "c10", text: "secretsmanager:GetSecretValue by a build role", answer: true, why: "It reads a secret, yet Secrets Manager logs it as a management event. A use operation can still be on the default side." },
          { id: "c11", text: "cloudtrail:StopLogging on the main trail", answer: true, why: "Changing the trail itself is a management event, and one an attacker hopes you are not watching." },
          { id: "c12", text: "dynamodb:PutItem into the clinic directory table", answer: false, why: "Writing one item is data-plane work. Data event." },
          { id: "c13", text: "s3:PutBucketPolicy on the visit audio bucket", answer: true, why: "A bucket policy decides who may reach the data, so changing it is control-plane work. Management event." },
          { id: "c14", text: "s3:DeleteObject of an old export", answer: false, why: "Deleting one object is an object operation. Data event, invisible without a selector." },
        ],
        lesson: "Manage a resource and it is a management event; use it and it is usually a data event. Usually: some services log their use operations on the management side, so check the service before you call a default trail blind.",
        fieldNote: "In CloudTrail the field eventCategory reads Management or Data, and managementEvent is true or false. In a trail's settings, data events appear only under Data events with a selector per resource type.",
      },
      {
        kind: "reader",
        title: "Read One Audit Record",
        teaches: "Reading a CloudTrail record field by field: the service, the operation, the principal, the kind of key, the resource asked for, the source address, and what the record leaves out. It practices the second half of the reading on a record from another service. On the job this is how every cloud alert starts.",
        hints: [
          "The principal is in userIdentity: arn names it, type says whether it is an IAM user or a role session.",
          "The first four characters of accessKeyId tell you the kind of key; the primer lists the two prefixes. The resource asked for sits under requestParameters.",
        ],
        primer: {
          title: "Six fields to read first",
          points: [
            "`eventSource`: the service. `eventName`: the operation.",
            "`userIdentity.arn`: who made the call. `userIdentity.accessKeyId`: the key that signed it. **AKIA** is a long-term IAM user key, **ASIA** a temporary role session key.",
            "`requestParameters`: what was asked for. `sourceIPAddress`: where the request came from.",
            "Read what is missing as well. A record proves a call happened. It often holds no content: `responseElements` can be null.",
          ],
          example: {
            label: "Worked example (a different record)",
            lines: [
              "`\"eventSource\": \"sqs.amazonaws.com\"`, `\"eventName\": \"CreateQueue\"`",
              "`\"arn\": \"arn:aws:iam::111122223333:user/deploy-bot\"`, `\"accessKeyId\": \"AKIA...\"`",
              "An IAM user, deploy-bot, signing with its long-term key, created a queue.",
            ],
          },
        },
        prompt: "Imani pulls one record from Brightwater's trail: a build job fetched a secret at 02:10. Read it the way you will read every Bedrock record later, then answer each objective from the record itself.",
        source: `CloudTrail record · account ${ACCOUNT} · eu-west-1 · 3 Nov 2026 (UTC)`,
        header: ["{"],
        lines: [
          '  "eventVersion": "1.09",',
          '  "eventTime": "2026-11-03T02:10:44Z",',
          '  "eventSource": "secretsmanager.amazonaws.com",',
          '  "eventName": "GetSecretValue",',
          '  "eventType": "AwsApiCall",',
          '  "eventCategory": "Management",',
          '  "awsRegion": "eu-west-1",',
          `  "userIdentity": { "type": "AssumedRole", "arn": "arn:aws:sts::${ACCOUNT}:assumed-role/bw-build-runner/job-55120", "accessKeyId": "ASIAW6BRT4HNBEXAMPLE" },`,
          '  "sourceIPAddress": "198.51.100.61",',
          '  "userAgent": "aws-sdk-java/2.25.40 Linux/5.10 OpenJDK_64-Bit_Server_VM",',
          `  "requestParameters": { "secretId": "arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:prod/notes-db-AbC123" },`,
          '  "responseElements": null,',
          '  "requestID": "6e0f2b9a-41c7-4d3a-9e85-2b7c1d04a9f6",',
          '  "eventID": "c3d18f20-7b5e-4a96-8c01-f4e2a6b97d35",',
          '  "readOnly": true,',
          '  "managementEvent": true',
        ],
        notes: {
          1: "eventTime: when the call happened, in UTC. Useful for pairing, but it says nothing about who.",
          2: "eventSource: the service that received the call, here Secrets Manager. It is the same for every call to that service.",
          3: "eventName: the operation. It says what was done, not who did it or to what.",
          5: "eventCategory: Management. A use operation, logged on the management side, so a default trail holds it.",
          6: "awsRegion: where the request was sent.",
          9: "userAgent: the client software. It hints at the tool, but anyone can set it.",
          12: "requestID: generated by AWS for this request. No other system shares it unless something copies it.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [7], task: "Tap the line that names the principal and the key that signed the call.", hint: "Look inside userIdentity.", why: "userIdentity holds both: the arn names a session of the role bw-build-runner, and accessKeyId shows the key." },
          { id: "o2", type: "value", answer: ["ASIA"], task: "Type the four-character prefix of the access key. It tells you what kind of key signed the call.", hint: "Read the start of accessKeyId.", why: "ASIA marks a temporary key issued for a role session. An IAM user's long-term key would start with AKIA." },
          { id: "o3", type: "line", answer: [10], task: "Tap the line that says which resource was asked for.", hint: "The resource is part of the request.", why: "requestParameters.secretId names the secret. For a model call the same place holds the model ID." },
          { id: "o4", type: "line", answer: [8], task: "Tap the line that says where the request came from.", hint: "An IP address, not the region.", why: "sourceIPAddress is the address the call was made from. Compare it with the networks you know." },
          { id: "o5", type: "line", answer: [11], task: "The secret's value is not in this record. Tap the line that shows the response was not recorded.", hint: "Look for a field that is null.", why: "responseElements is null: the record proves the secret was read, never what it said. A model call's record works the same way: no prompt, no answer." },
        ],
        lesson: "A cloud audit record answers who, what operation, on which resource, from where. It rarely answers what was said. Read the key prefix every time: AKIA and ASIA lead to very different owners.",
        fieldNote: "In a SIEM these fields are flattened: in Microsoft Sentinel's AWSCloudTrail table they are UserIdentityArn, UserIdentityAccessKeyId, RequestParameters and SourceIpAddress. For reference, the same field on other records: Bedrock Converse / InvokeModel: eventCategory Management.",
      },
    ],

    // ── Reading 2: the gateway record ──
    "llmapi-r2": [
      {
        kind: "trace",
        title: "Both Halves of One Call",
        teaches: "Walking one model call from the gateway request row, to the gateway's token table, to the cloud audit record. It practices the reading's two gateway tables, the CorrelationId join, and pairing a gateway row with a CloudTrail record that shares no ID with it. On the job this is how you name the application behind any Bedrock call.",
        hints: [
          "Step one is in the gateway table: the subscription names the application, and the time narrows it down.",
          "Compare each column of the CloudTrail row with what steps 1 and 2 gave you.",
        ],
        primer: {
          title: "One ID inside, none outside",
          points: [
            "`ApiManagementGatewayLogs`: one row per request. **ApimSubscriptionId** names the application whose key was used.",
            "`ApiManagementGatewayLlmLog`: the model and the tokens. Its **CorrelationId** equals the CorrelationId of the same request in the first table.",
            "CloudTrail sees the gateway, not the application, and shares no ID with it. With no shared ID, every identifying column must agree inside a short window. A row that agrees on some columns only is someone else's call.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "Gateway row 08:00:03, subscription sub-hr-bot, model X.",
              "CloudTrail at 08:00:04 has model X but principal role/etl. Wrong principal: not the gateway's call.",
              "CloudTrail at 08:00:05 has model X and the gateway user, two seconds later. Every column agrees: that is the other half.",
            ],
          },
        },
        prompt: "Thursday 15:02. A billing clerk says Code Assist, the internal tool that suggests billing codes for a visit, returned a code that makes no sense. Imani wants the whole story of that one request, from the gateway to the cloud. Click the row that answers each step.",
        lead: "Code Assist (subscription sub-code-assist), a successful request at about 15:02 UTC on 6 November",
        steps: [
          {
            id: "s1",
            ask: "Find the Code Assist request at 15:02 that succeeded.",
            source: "ApiManagementGatewayLogs",
            columns: ["TimeGenerated", "ApimSubscriptionId", "CallerIpAddress", "ResponseCode", "CorrelationId"],
            rows: [
              ["15:01:37", "sub-visit-notes", "10.20.4.17", "200", "a91c4e02-77d1-4b0f-8e3a-5d2c6b1f0e47"],
              ["15:02:09", "sub-code-assist", "10.20.7.30", "429", "3be07d51-1c8a-4e62-9f04-b7d5a2c3e918"],
              ["15:02:14", "sub-triage-chat", "10.20.5.11", "200", "d4f60a8b-2e19-4c75-a1b3-0c9e7f52d684"],
              ["15:02:31", "sub-code-assist", "10.20.7.31", "200", "e2a7d9c3-58b0-4f1e-b6d4-91f3c0a8e725"],
              ["15:03:02", "sub-code-assist", "10.20.7.30", "200", "7f13b6e8-a4c2-4d09-8e5f-2c61d0b9a3f4"],
            ],
            answer: 3,
            why: "sub-code-assist at 15:02 with ResponseCode 200. The 15:02:09 row returned 429, so the gateway's token limit stopped it and no model call followed.",
            learned: "Code Assist request at 15:02:31, CorrelationId e2a7d9c3…",
          },
          {
            id: "s2",
            ask: "Which model did that request reach, and how many tokens did it use? Pick its row.",
            source: "ApiManagementGatewayLlmLog",
            columns: ["TimeGenerated", "CorrelationId", "ModelName", "PromptTokens", "CompletionTokens", "TotalTokens"],
            rows: [
              ["15:02:15", "d4f60a8b-2e19-4c75-a1b3-0c9e7f52d684", "gpt-4o", "812", "240", "1052"],
              ["15:02:32", "e2a7d9c3-58b0-4f1e-b6d4-91f3c0a8e725", "amazon.nova-pro-v1:0", "3906", "611", "4517"],
              ["15:02:33", "e2a7d9c3-58b0-4f1e-b6d4-91f3c0a8e752", "amazon.nova-pro-v1:0", "1188", "302", "1490"],
              ["15:03:03", "7f13b6e8-a4c2-4d09-8e5f-2c61d0b9a3f4", "amazon.nova-pro-v1:0", "3610", "570", "4180"],
            ],
            answer: 1,
            why: "CorrelationId matches exactly, character for character. The row at 15:02:33 looks the same at a glance, but its ID ends …e752, not …e725: a different request.",
            learned: "Model amazon.nova-pro-v1:0, 4,517 tokens",
          },
          {
            id: "s3",
            ask: "Now the cloud side. Which CloudTrail record is the other half of this call?",
            source: "CloudTrail (Bedrock events)",
            columns: ["eventTime", "eventName", "userIdentity.arn", "requestParameters.modelId", "sourceIPAddress"],
            rows: [
              ["15:02:32", "Converse", `arn:aws:sts::${ACCOUNT}:assumed-role/data-platform-adhoc/k.osei`, "amazon.nova-pro-v1:0", "198.51.100.57"],
              ["15:02:32", "Converse", `arn:aws:iam::${ACCOUNT}:user/svc-apim-gateway`, "eu.anthropic.claude-sonnet-4-5-20250929-v1:0", "203.0.113.40"],
              ["15:02:33", "Converse", `arn:aws:iam::${ACCOUNT}:user/svc-apim-gateway`, "amazon.nova-pro-v1:0", "203.0.113.40"],
              ["15:03:15", "Converse", `arn:aws:iam::${ACCOUNT}:user/svc-apim-gateway`, "amazon.nova-pro-v1:0", "203.0.113.40"],
            ],
            answer: 2,
            why: "All three keys match: two seconds after the request row and one after the token row, the same model, and svc-apim-gateway, the gateway's own identity. The first row has the right time and model but another principal, so it never passed the gateway. The second has the gateway but another model. The last is 44 seconds after the request row, too late to be this call.",
            learned: "CloudTrail record at 15:02:33 by svc-apim-gateway",
          },
        ],
        fieldNote: "In the log workspace, `ApiManagementGatewayLlmLog | join kind=inner (ApiManagementGatewayLogs) on CorrelationId` gives the inside join. The CloudTrail pairing is a time-window join, which is why a few seconds of clock drift matter.",
      },
    ],

    // ── Drill before the graded triage of a call outside the gateway ──
    "llmapi-ac1": [
      {
        kind: "queue",
        title: "The Gateway Rule, Three Times",
        teaches: "Separating three outcomes of one detection rule: a true positive to escalate, a benign true positive that is authorized, and a false positive where the rule itself misfired. It practices the end of the second reading. On the job, the label you pick decides whether someone tunes the rule, closes the alert, or wakes the on-call.",
        hints: [
          "First ask whether the rule did what it says: a Bedrock invocation by a principal other than svc-apim-gateway. If the event is not an invocation, the rule misfired.",
          "If the rule did fire correctly, the question becomes authorization. Use Verify with IT to reach the owner; a confirmed owner makes it benign, an unknown long-term key with no owner makes it an escalation.",
        ],
        primer: {
          title: "Three labels, three meanings",
          points: [
            "**True positive**: the rule caught what it looks for, and it is not authorized. Escalate.",
            "**Benign true positive**: the rule caught what it looks for, and the activity is authorized. Close, note why, keep the rule.",
            "**False positive**: the rule fired on something it should not match. The rule is at fault, so it needs tuning.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: new admin added to a database. It fires for a DBA on an approved ticket: benign true positive.",
              "It fires because a backup job re-saved an existing admin unchanged: false positive, the rule matched a non-change.",
            ],
          },
        },
        prompt: "Brightwater's rule \"Bedrock call by a principal other than svc-apim-gateway\" fired three times overnight. Open each alert, read the fields, and close or escalate it the way Imani would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "01:12", severity: "Medium", rule: "Bedrock call outside the gateway", entity: "platform-oncall (role)",
            fields: [
              { k: "eventName", v: "InvokeModel" },
              { k: "eventType", v: "AwsApiCall" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/platform-oncall/d.achterberg` },
              { k: "accessKeyId", v: "ASIAW6BRT4HNKEXAMPLE" },
              { k: "sourceIPAddress", v: "198.51.100.12 (Brightwater office egress)" },
              { k: "requestParameters.modelId", v: "amazon.nova-pro-v1:0" },
              { k: "Calls in the hour", v: "3" },
              { k: "Gateway rows, same window", v: "none" },
            ],
            context: "At 00:40 the gateway had a 25-minute outage. platform-oncall is the role the on-call engineer uses, and three calls is a smoke test, not a workload.",
            verify: { result: "confirmed", message: "Platform on-call rota: d.achterberg was on call and ran the post-outage smoke test straight against Bedrock, as the outage runbook says. Logged in the incident record." },
            answer: "btp",
            why: "The rule fired correctly: a real invocation by another principal, with no gateway row. The on-call record confirms it was authorized, so it is a benign true positive. Note the record on the alert and keep the rule.",
          },
          {
            id: "a2", time: "03:40", severity: "Medium", rule: "Bedrock call outside the gateway", entity: "j.ferrante (console user)",
            fields: [
              { k: "eventName", v: "ListFoundationModels" },
              { k: "eventType", v: "AwsApiCall" },
              { k: "readOnly", v: "true" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/platform-admin/j.ferrante` },
              { k: "sourceIPAddress", v: "198.51.100.12 (Brightwater office egress)" },
              { k: "requestParameters", v: "null" },
            ],
            context: "The rule's query matches eventSource bedrock.amazonaws.com and a principal other than svc-apim-gateway. It does not filter on eventName.",
            answer: "fp",
            why: "ListFoundationModels lists the catalog. It is not a model invocation, so the rule matched something it was never meant to. That is a false positive: scope the rule to the invocation operations.",
          },
          {
            id: "a3", time: "04:58", severity: "High", rule: "Bedrock call outside the gateway", entity: "contractor-qa (IAM user)",
            fields: [
              { k: "eventName", v: "Converse" },
              { k: "eventType", v: "AwsApiCall" },
              { k: "userIdentity.arn", v: `arn:aws:iam::${ACCOUNT}:user/contractor-qa` },
              { k: "accessKeyId", v: "AKIAW6BRT4HNMEXAMPLE" },
              { k: "sourceIPAddress", v: "203.0.113.199 (not in Brightwater's network inventory)" },
              { k: "userAgent", v: "python-requests/2.31.0" },
              { k: "requestParameters.modelId", v: "amazon.nova-pro-v1:0" },
            ],
            context: "contractor-qa belonged to a testing firm whose contract ended in September.",
            verify: { result: "unverified", message: "Vendor management: the testing contract closed on 30 September. Nobody owns this user now." },
            answer: "esc",
            why: "The rule fired correctly, and nothing authorizes it: a long-term AKIA key of a user nobody owns, from an outside address. True positive. Escalate and have the key deactivated.",
          },
        ],
        fieldNote: "In Sentinel the verdict is the incident's Classification: True positive, Benign positive, or False positive. Benign positive is the portal's name for a benign true positive.",
      },
    ],

    // ── Reading 3: volume, streaming and the logging switch ──
    "llmapi-r3": [
      {
        kind: "hunt",
        title: "Requests per Application",
        teaches: "Building a gateway query that joins the token table to the request table on CorrelationId and groups by the application, not by a server or an endpoint. It practices the first part of the third reading. On the job this is the query behind every \"who is using which model\" question.",
        hints: [
          "The model lives in ApiManagementGatewayLlmLog, the application in ApiManagementGatewayLogs. You need both, so the join must use the column they share.",
          "Group by the column that names the application. An application can run on more than one server, and every request through one gateway API goes to the same endpoint.",
        ],
        primer: {
          title: "Filter, join, group",
          points: [
            "Each line filters or reshapes what the line above returned.",
            "`join kind=inner (OtherTable) on Column` keeps only rows whose Column value exists on both sides. Join on a column both tables really share.",
            "`summarize count() by Column` gives one row per distinct value of Column, with a count beside it.",
          ],
          example: {
            label: "A short query on another table",
            lines: [
              "`SigninLogs`",
              "`| where ResultType == \"50126\"`",
              "`| summarize count() by UserPrincipalName`",
              "Failed sign-ins, counted per user.",
            ],
          },
        },
        prompt: "Finance asks how many gpt-4o requests each Brightwater application sent this morning. Build the query a line at a time. Every result you see is what that line really returns.",
        language: "KQL",
        console: "Logs",
        start: "ApiManagementGatewayLlmLog",
        goal: "one row per application, with its gpt-4o request count",
        tables: [
          {
            name: "ApiManagementGatewayLlmLog",
            note: "Model and token details: one or more rows per request (large messages are split); CorrelationId ties them. Here every request fits in one row.",
            columns: ["TimeGenerated", "CorrelationId", "ModelName", "TotalTokens"],
            rows: [
              ["09:01:02", "c-101", "gpt-4o", "3820"],
              ["09:03:02", "c-102", "eu.anthropic.claude-sonnet-4-5-20250929-v1:0", "960"],
              ["09:04:02", "c-103", "gpt-4o", "4110"],
              ["09:06:02", "c-104", "gpt-4o", "1270"],
              ["09:07:02", "c-105", "eu.anthropic.claude-sonnet-4-5-20250929-v1:0", "1105"],
              ["09:09:02", "c-106", "gpt-4o", "2975"],
              ["09:12:02", "c-107", "gpt-4o", "1340"],
            ],
          },
          {
            name: "ApiManagementGatewayLogs",
            note: "One row per gateway request.",
            columns: ["TimeGenerated", "CorrelationId", "ApimSubscriptionId", "CallerIpAddress", "BackendUrl", "ResponseCode"],
            rows: [
              ["09:01:01", "c-101", "sub-visit-notes", "10.20.4.17", "brightwater-aoai.openai.azure.com", "200"],
              ["09:03:01", "c-102", "sub-triage-chat", "10.20.5.11", "bedrock-runtime.eu-west-1.amazonaws.com", "200"],
              ["09:04:01", "c-103", "sub-triage-chat", "10.20.5.11", "brightwater-aoai.openai.azure.com", "200"],
              ["09:06:01", "c-104", "sub-visit-notes", "10.20.4.18", "brightwater-aoai.openai.azure.com", "200"],
              ["09:07:01", "c-105", "sub-visit-notes", "10.20.4.17", "bedrock-runtime.eu-west-1.amazonaws.com", "200"],
              ["09:09:01", "c-106", "sub-code-assist", "10.20.7.30", "brightwater-aoai.openai.azure.com", "200"],
              ["09:12:01", "c-107", "sub-visit-notes", "10.20.4.17", "brightwater-aoai.openai.azure.com", "200"],
            ],
          },
        ],
        rungs: [
          {
            id: "model", ask: "Line 2: keep the gpt-4o requests.",
            choices: [
              { id: "a", text: '| where ModelName == "gpt-4o"', right: true, why: "Five gpt-4o requests remain.", apply: { op: "where", col: "ModelName", test: "eq", value: "gpt-4o" } },
              { id: "b", text: '| where ModelName has "claude"', why: "That keeps the Bedrock requests, the other model.", apply: { op: "where", col: "ModelName", test: "has", value: "claude" } },
              { id: "c", text: '| where ApimSubscriptionId == "sub-visit-notes"', why: "This table has no subscription column, so the console cannot resolve it. The application lives in the other table.", apply: { op: "where", col: "ApimSubscriptionId", test: "eq", value: "sub-visit-notes" } },
            ],
          },
          {
            id: "join", ask: "Line 3: bring in the request table, so each request gets its application.",
            choices: [
              { id: "a", text: "| join kind=inner (ApiManagementGatewayLogs) on ModelName", why: "The request table has no ModelName column, so the join cannot run. Join on what both tables share.", apply: { op: "join", table: "ApiManagementGatewayLogs", left: "ModelName", right: "ModelName" } },
              { id: "b", text: "| join kind=inner (ApiManagementGatewayLogs) on CorrelationId", right: true, why: "CorrelationId is the same value for the same request in both tables. Each gpt-4o request now carries its subscription.", apply: { op: "join", table: "ApiManagementGatewayLogs", left: "CorrelationId", right: "CorrelationId" } },
              { id: "c", text: "| join kind=inner (ApiManagementGatewayLogs) on TimeGenerated", why: "The two tables stamp the same request a second apart, so nothing matches. Time is not a key.", apply: { op: "join", table: "ApiManagementGatewayLogs", left: "TimeGenerated", right: "TimeGenerated" } },
            ],
          },
          {
            id: "group", ask: "Line 4: count the requests per application.",
            choices: [
              { id: "a", text: "| summarize count() by CallerIpAddress", why: "That counts per server. Visit Notes runs on two servers, so one application is split across two rows.", apply: { op: "summarize", by: ["CallerIpAddress"] } },
              { id: "b", text: "| summarize count() by BackendUrl", why: "Every gpt-4o request goes to the same Azure OpenAI endpoint, so you get one row that says nothing about who sent them.", apply: { op: "summarize", by: ["BackendUrl"] } },
              { id: "c", text: "| summarize count() by ApimSubscriptionId", right: true, why: "One row per application: Visit Notes 3, Triage Chat 1, Code Assist 1.", apply: { op: "summarize", by: ["ApimSubscriptionId"] } },
            ],
          },
        ],
        expect: 3,
        lesson: "Model and tokens live in one gateway table, the application in the other. Join them on CorrelationId, then group by the subscription. Group by anything else and you rank servers or endpoints, not applications.",
        fieldNote: "This morning every request fits in one token row. With message logging on, a large message is split into chunks across several rows that share one CorrelationId, so a count or a token total read straight off the token table can include the same request more than once.",
      },
      {
        kind: "reader",
        title: "Count Calls, Not Records",
        teaches: "Counting streaming model calls in CloudTrail without counting each one twice, and linking a stream-completion event to the call that produced it. It practices the streaming trap in the third reading. On the job it keeps a usage dashboard honest.",
        hints: [
          "Both events of one streaming call share eventName, user, address and user agent. Only one field differs between them.",
          "eventType AwsApiCall is the call itself. The stream-completion event has eventType AwsServiceEvent, and its parentRequestId holds the requestID of the call it belongs to.",
        ],
        primer: {
          title: "One streaming call, two events",
          points: [
            "A streaming operation writes the **API call** (eventType `AwsApiCall`) and, when the stream finishes, a **stream-completion event** (eventType `AwsServiceEvent`).",
            "The completion event carries the token counts, and `serviceEventDetails.parentRequestId` holds the requestID of its call.",
            "To count invocations, count only `AwsApiCall` rows.",
          ],
          example: {
            label: "Worked example (made-up IDs)",
            lines: [
              "AwsApiCall, requestID r-1 · AwsServiceEvent, parentRequestId r-1",
              "Two records, one invocation.",
            ],
          },
        },
        prompt: "Imani exported one minute of the gateway's streaming calls to Bedrock. Read the export, then answer from the lines themselves.",
        source: "CloudTrail export · eventName ConverseStream · svc-apim-gateway · 6 Nov 2026 11:20 to 11:21 UTC",
        header: ["eventTime, eventType, requestID, serviceEventDetails.parentRequestId, inputTokens, outputTokens"],
        lines: [
          "11:20:03, AwsApiCall, q-4410, -, -, -",
          "11:20:05, AwsServiceEvent, -, q-4410, 1204, 388",
          "11:20:11, AwsApiCall, q-4411, -, -, -",
          "11:20:19, AwsApiCall, q-4412, -, -, -",
          "11:20:20, AwsServiceEvent, -, q-4411, 2310, 517",
          "11:20:24, AwsServiceEvent, -, q-4412, 640, 212",
          "11:20:47, AwsApiCall, q-4413, -, -, -",
          "11:20:51, AwsServiceEvent, -, q-4413, 1580, 433",
        ],
        notes: {
          0: "An API call: the invocation itself. It holds no token counts.",
          2: "An API call. Its completion event comes later, after another call has started.",
          3: "An API call. Calls and completions interleave, so you cannot pair them by position.",
          6: "An API call, the last of the minute.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 4, match: "AwsApiCall", task: "How many streaming calls did the gateway make in this minute?", hint: "Count one kind of event only.", why: "Four AwsApiCall rows. Counting all eight records would double the number." },
          { id: "o2", type: "line", answer: [4], task: "Tap the stream-completion event that belongs to call q-4411.", hint: "Read parentRequestId, not the position in the list.", why: "parentRequestId q-4411 ties it to its call. It arrives after q-4412 started, so the line just below a call is not always its own completion." },
          { id: "o3", type: "value", answer: ["517"], task: "How many output tokens did call q-4411 produce? Type the number.", hint: "Token counts live on the completion event, not on the call.", why: "The completion event carries the counts: 2310 in, 517 out. The API call row has none." },
        ],
        lesson: "One streaming call writes two CloudTrail events with the same name. Count AwsApiCall for calls, read AwsServiceEvent for tokens, and join them on parentRequestId, never on position.",
        fieldNote: "In a SIEM, add eventType == \"AwsApiCall\" to any count of Bedrock invocations, and read token counts from the AwsServiceEvent rows.",
      },
      {
        kind: "intercept",
        title: "Who Switches Off the Record?",
        teaches: "Recognizing changes that switch off a security record (impairing a defense, MITRE ATT&CK T1685.002 Disable or Modify Cloud Log) and letting the ordinary ones through. It practices the logging-switch trap in the third reading on other logs. On the job these are the events to alert on every time.",
        hints: [
          "Ask of each event: after it, is something no longer written down, or written somewhere nobody reads?",
          "A ticket or a new destination that replaces an old one makes a logging change ordinary. A stop, a delete or a narrowing with nothing after it is the pattern to block.",
        ],
        primer: {
          title: "Blinding the watcher",
          points: [
            "An intruder who switches off a log hides everything that follows. ATT&CK names it **T1685.002, Disable or Modify Cloud Log** (older packs still say T1562.008), under the tactic **Defense Impairment (TA0112)**.",
            "The changes themselves are control-plane operations, so they are recorded as management events, even when the log they control is not.",
            "Judge the change, then its context: a ticket, an owner, and whether logging comes back.",
          ],
          example: {
            label: "Worked example (another platform)",
            lines: [
              "A firewall admin disables syslog forwarding at 23:50, no ticket, nothing re-enabled: block.",
              "The same admin moves forwarding to a new collector under an approved change: let through.",
            ],
          },
        },
        prompt: "Events land on Brightwater's audit log store. Block each one that leaves Brightwater with less on record than before, with nothing to say it was approved. Let the ordinary ones through.",
        protect: "the audit log store",
        blockLabel: "Block",
        passLabel: "Let through",
        seconds: 11,
        items: [
          { id: "i1", text: "cloudtrail:StopLogging", sub: "main trail · role dev-sandbox · 23:41 · no ticket · nothing re-enabled in the next 2 h", bad: true, why: "Stopping the trail ends the audit record for the whole account. No ticket, a sandbox role, late at night, and logging never came back." },
          { id: "i2", text: "cloudtrail:DescribeTrails", sub: "auditor role · 10:05", bad: false, why: "A read. It changes nothing, and auditors run it every week." },
          { id: "i3", text: "Delete diagnostic setting", sub: "apim-brightwater · sends gateway logs to the workspace · no change record", bad: true, why: "That setting is what sends the gateway's request and token rows to the workspace. Delete it and the application half of every call disappears." },
          { id: "i4", text: "cloudtrail:StartLogging", sub: "main trail · platform team · CHG-4471", bad: false, why: "Turning logging on adds to the record." },
          { id: "i5", text: "cloudtrail:PutEventSelectors", sub: "main trail · management events set to None · no ticket", bad: true, why: "The trail still exists, but it now records nothing. Narrowing a trail is as blinding as stopping it, and quieter." },
          { id: "i6", text: "Create diagnostic setting", sub: "apim-brightwater · adds a second workspace · CHG-4480", bad: false, why: "A new destination that adds a copy. Nothing is lost." },
          { id: "i7", text: "s3:PutBucketLifecycle", sub: "trail log bucket · expire all objects after 1 day · no ticket", bad: true, why: "The trail keeps writing, but every record is deleted a day later. A retention change can erase the record as surely as a stop." },
          { id: "i11", text: "cloudtrail:StopLogging", sub: "regional trail · platform team · 14:05 · CHG-4503 · StartLogging at 14:11", bad: false, why: "A planned pause under an approved change, and logging came back six minutes later. Note the gap on the ticket and let it through." },
          { id: "i8", text: "cloudtrail:CreateTrail", sub: "org trail for a new account · platform team · CHG-4492", bad: false, why: "A new trail adds coverage." },
          { id: "i9", text: "cloudtrail:DeleteTrail", sub: "regional trail · user contractor-ops · 02:14", bad: true, why: "Deleting a trail removes the record outright. A contractor at two in the morning makes it worse." },
          { id: "i10", text: "cloudtrail:LookupEvents", sub: "SOC analyst · investigating an alert", bad: false, why: "A search of the event history. Reading the record never harms it." },
        ],
        lesson: "Any change that leaves less on record (stop, delete, narrow, expire) is a defense being switched off. The question that settles it is always the same: is there an approval, and did logging come back?",
        fieldNote: "These events are in CloudTrail under eventSource cloudtrail.amazonaws.com and s3.amazonaws.com, and in Azure in the AzureActivity table as Microsoft.Insights/diagnosticSettings/delete. Most SOCs alert on every one of them.",
      },
    ],

    // ── Drill before the graded triage order: another rule, same habit ──
    "llmapi-o1": [
      {
        kind: "sequence",
        title: "The Trail Rule, Step by Step",
        teaches: "Ordering the triage of a logging-change alert: first everything the record in hand can tell you, then the searches and people outside it, and the verdict last. It practices the triage habit of the third reading on a different rule. On the job it stops you paging an owner about a record you have not finished reading.",
        hints: [
          "Start with the question that can end the triage at once: is this event a change at all, or a harmless read the rule caught by mistake?",
          "Use up the record before you leave it. Other events and other people come after, and the decision comes once an approval, or its absence, is on the table.",
        ],
        primer: {
          title: "The record first, then the world around it",
          points: [
            "Everything in the record is free and instant. Searches, tickets and people cost time, so they come after the record is read.",
            "Inside the record, check first that the rule matched what it is meant to match. A read that slipped through ends the triage early.",
            "Reach out last: you can only ask the right person the right question once you know who acted and what changed.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: a mailbox forwarding rule was created. Confirm it created a rule rather than listing rules, then read who made it and where it forwards.",
              "Then search for a matching help-desk request, then ask the mailbox owner. Decide last.",
            ],
          },
        },
        prompt: "Brightwater's rule \"Logging change on a CloudTrail trail\" fires at 21:15 for cloudtrail:PutEventSelectors on the main trail. Imani asks for the triage in the order you would really work it. Tap the steps from first to last.",
        miss: "Not yet. Finish what the record itself can tell you before you go to other events or other people.",
        items: [
          { id: "ask", text: "Ask change management and the trail's owner whether this change was planned", note: "People come after the data: by now you know whom to ask and exactly what about." },
          { id: "verb", text: "Confirm the eventName changes logging, not a read such as GetEventSelectors or DescribeTrails", note: "If it is a read, the rule misfired and the triage ends here, before anyone else is disturbed." },
          { id: "later", text: "Search the trail's later events for StartLogging or a selector change that restores coverage", note: "The first step outside this record: whether logging came back is written in other events." },
          { id: "read", text: "Read userIdentity and requestParameters: who changed which trail, and what it now records", note: "Still the record in hand. It names the actor, the key type and how much the trail lost." },
          { id: "decide", text: "Decide, and write on the alert what settled it", note: "Last, once the record, the later events and the answer from the owner are all in." },
        ],
        order: ["verb", "read", "later", "ask", "decide"],
        doneNote: "The record answered its questions first: is it a change, who made it, what it changed. Only then did you search other events and ask people, and the verdict came last, when an approval or its absence was on the table.",
        fieldNote: "In CloudTrail the trail is named in requestParameters.trailName, and a selector change carries the new eventSelectors or advancedEventSelectors in requestParameters. A later StartLogging or PutEventSelectors on the same trail is the record that says coverage came back.",
      },
    ],
  },
};

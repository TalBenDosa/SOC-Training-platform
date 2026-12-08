import type { RoomExperience } from "./types";

// "Operation Open Tab" for the "ai-api-key-abuse" room.
// Script: docs/campaign/115-ai-api-key-abuse.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Quillfeather Games, the small studio of the readings, with Tomas Lindqvist
// (gameplay programmer, from the graded tasks) and Wren Halloway, the studio's security lead, invented
// inside Quillfeather because the readings name no lead.
// Signature: following a leaked key through the logs. Where it leaked (the GitHub audit trail and the
// secret scanning alert), which calls it signed (the rule pack and the per-key hunt), how the bill grows
// (the token worksheet) and the containment order (the pathway).
// Game mix: defuse + hunt + pathway, plus reader, anatomy, worksheet and queue (field and guided work).
// Lab data differs from the graded tasks:
// - The GitHub labs follow a second repository, quillfeather/shader-snippets, and a key in
//   tools/bake/config.ini, made public on 6 November and private again the same evening; the graded tasks
//   follow npc-dialogue-proto, tools/loadtest/.env and 17 November (la1, q2). The alert in the anatomy is
//   inactive, the graded one is active. The AKIA prefix is shown as a labeled value, never asked (q1).
// - The rule pack contrasts AccessDeniedException, the Converse trap, the logging delete, an approved
//   model agreement, catalog reads, and two Converse ValidationExceptions on temperature on nova-lite (an
//   app bug from 192.0.2.10 against a probe by another key); la2 is InvokeModel on a Claude Haiku 4.5 profile (la2, m1, ac1). The
//   approved model agreement is an admin role with a ticket in the home Region; the graded one is a service
//   user with no ticket in us-west-2 (ac1).
// - The hunt runs on 10 November over svc-art-tools and svc-qa-bot, whose second key calls from
//   203.0.113.140/.141; the graded pivot is svc-npc-dialogue with AKIAQF7NPCLD3EXAMPLE and
//   198.51.100.44/.61 (la2, f1). No lab orders the case's stages (o1); the defuse primer lists them as data.
// - The worksheet prices five minutes of the outside key's streams; the graded spike is a CI load test.
// - The containment pathway handles a different credential, the Amazon Polly key of svc-voice-lines found
//   in a modding forum post (q3).
// - The boss drill queue holds a nightly localization batch on loc-batch-runner from the build farm,
//   the same role from an outside address, and a rule that counted stream-completion records as calls;
//   the graded case is ci-loadtest-runner under ticket QF-2291 from 192.0.2.10 (ac2).

const ACCOUNT = "444455556666";

export const AI_API_KEY_ABUSE: RoomExperience = {
  roomId: "ai-api-key-abuse",
  codename: "Operation Open Tab",
  theme: "opentab",
  handler: { name: "Wren Halloway", role: "Security Lead, Quillfeather Games" },
  briefing: [
    "Quillfeather Games. A small studio, a writers' prototype that asks a hosted model for NPC lines, and an AWS access key that pays for every word.",
    "A key that reaches a public repository is an open tab: anyone who copies it orders on the studio's account.",
    "The logs tell the whole story, if you read them in order: where it leaked, which calls it signed, how fast the bill grows.",
    "Wren Halloway wants an analyst who can follow one key from the leak to the last call, and close the tab in the right order.",
  ],
  mission: "Read the GitHub trail of a leaked key, arm the rules that catch its quiet checks, pivot on the key itself, price what it spends, tell an honest spike from abuse, and contain the key in an order you can undo.",
  estimate: "~50 min",
  look: { primary: "#fda4af", secondary: "#a7f3d0", warn: "#ef4444" },
  scene: "facilityopentab",
  layout: "facility",
  stations: [
    {
      id: "leak",
      label: "The Leak",
      topic: "Access keys and their prefix · where keys leak · secret scanning alerts · the GitHub audit log",
      tagline: "A password that spends money",
      building: "archive",
      taskIds: ["aikey-r1", "aikey-q1", "aikey-la1", "aikey-q2"],
    },
    {
      id: "checks",
      label: "The Quiet Checks",
      topic: "The LLMjacking pattern · the access check · the Converse trap · the fields to read",
      tagline: "Calls built to fail",
      building: "lab",
      taskIds: ["aikey-r2", "aikey-la2", "aikey-m1"],
    },
    {
      id: "enable",
      label: "Nobody Ordered",
      topic: "The enable stage · the order of the abuse, from exposure to cost",
      tagline: "From the leak to the bill",
      building: "emergency",
      taskIds: ["aikey-ac1", "aikey-o1"],
    },
    {
      id: "scope",
      label: "Scope by Key",
      topic: "Pivoting on the key · counting tokens · look-alikes · revoke, rotate, scope, quota",
      tagline: "How the bill grows",
      building: "office",
      taskIds: ["aikey-r3"],
    },
    {
      id: "close",
      label: "Close the Tab",
      topic: "Benign true positive · the pivot under pressure · revoke before delete",
      tagline: "Who made the spike, and from where?",
      building: "control",
      taskIds: ["aikey-ac2", "aikey-f1", "aikey-q3"],
      boss: true,
    },
  ],
  personas: {
    "aikey-q1": { name: "Wren Halloway", role: "Security Lead", line: "Before we chase anything, tell me what kind of key this is." },
    "aikey-la1": { name: "Wren Halloway", role: "Security Lead", line: "The audit log wrote something about the prototype repository. Read it with me." },
    "aikey-q2": { name: "Tomas Lindqvist", role: "Gameplay Programmer", line: "I pushed a commit that removes the file. Can we close the alert?" },
    "aikey-la2": { name: "Wren Halloway", role: "Security Lead", line: "A Bedrock error rule just fired. Walk me through the record." },
    "aikey-m1": { name: "Wren Halloway", role: "Security Lead", line: "Five events from the key's trail. Tell me what each one says." },
    "aikey-ac1": { name: "Wren Halloway", role: "Security Lead", line: "The enablement rule fired. Work it through before you call it." },
    "aikey-o1": { name: "Wren Halloway", role: "Security Lead", line: "Lay the case out in the order the logs wrote it." },
    "aikey-ac2": { name: "Wren Halloway", role: "Security Lead", line: "Two days on, the token rule fires. Read it before you react." },
    "aikey-f1": { name: "Wren Halloway", role: "Security Lead", line: "One user, two keys. Show me where the stream came from." },
    "aikey-q3": { name: "Wren Halloway", role: "Security Lead", line: "The incident lead wants the key gone. Tell me how we do it." },
  },
  briefings: {
    // ── Reading 1: where a key leaks, and what GitHub writes down ──
    "aikey-r1": [
      {
        kind: "reader",
        title: "The Trail of a Second Repository",
        teaches: "Reading the GitHub audit log of one repository: the push protection bypass, the secret scanning events and the visibility changes, with visibility and previous_visibility. It practices the audit log part of the first reading. On the job it tells you when a secret became readable, and by whom.",
        hints: [
          "Read the action field of each line first. It names what happened; the other fields say who and to what.",
          "On a repo.access line, compare visibility with previous_visibility. The change runs in the direction from previous_visibility to visibility.",
        ],
        primer: {
          title: "Four actions that matter for a leaked secret",
          points: [
            "`secret_scanning_push_protection.bypass`: a user overrode the block that stops a secret being pushed.",
            "`secret_scanning_alert.create`: GitHub found a secret and opened an alert. `secret_scanning_alert.public_leak`: the secret of an alert was leaked in a public repository.",
            "`repo.access`: the visibility changed. Read `previous_visibility` then `visibility`.",
            "A secret in the **history** stays there after a later commit removes the file. Whoever could read the history while it was open may have copied it.",
          ],
          example: {
            label: "Worked example (another organization)",
            lines: [
              "`\"action\":\"repo.access\", \"previous_visibility\":\"internal\", \"visibility\":\"private\"`",
              "The repository went from internal to private. Fewer readers from now on, but nothing already copied comes back.",
            ],
          },
        },
        prompt: "Wren pulls the audit log of quillfeather/shader-snippets, a small repository of shader code, from two weeks before the prototype incident. Read it the way you will read the prototype's trail, then answer each objective from the lines.",
        source: "GitHub audit log · org quillfeather · repo quillfeather/shader-snippets · 28 Oct to 6 Nov 2026",
        lines: [
          '{"@timestamp":1793178160000,"action":"repo.create","actor":"m-castell","org":"quillfeather","repo":"quillfeather/shader-snippets","visibility":"private"}',
          '{"@timestamp":1793178312000,"action":"repo.add_member","actor":"m-castell","org":"quillfeather","repo":"quillfeather/shader-snippets","user":"j-arendt"}',
          '{"@timestamp":1793179135000,"action":"secret_scanning_push_protection.bypass","actor":"m-castell","org":"quillfeather","repo":"quillfeather/shader-snippets"}',
          '{"@timestamp":1793179171000,"action":"secret_scanning_alert.create","org":"quillfeather","repo":"quillfeather/shader-snippets"}',
          '{"@timestamp":1793982068000,"action":"repo.access","actor":"j-arendt","org":"quillfeather","repo":"quillfeather/shader-snippets","visibility":"public","previous_visibility":"private"}',
          '{"@timestamp":1793982287000,"action":"secret_scanning_alert.public_leak","org":"quillfeather","repo":"quillfeather/shader-snippets"}',
          '{"@timestamp":1793990240000,"action":"repo.access","actor":"m-castell","org":"quillfeather","repo":"quillfeather/shader-snippets","visibility":"private","previous_visibility":"public"}',
        ],
        notes: {
          0: "repo.create: the repository is born private. Nothing is exposed yet.",
          1: "repo.add_member: a colleague gets access. An ordinary event, and not one that exposes anything outside the studio.",
          3: "secret_scanning_alert.create: GitHub found the secret a few seconds after it landed and opened an alert. The secret is now in the history.",
          5: "public_leak: GitHub notes that an alert's secret now sits in a public repository. It follows the visibility change, it does not cause it.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [2], task: "Tap the line where someone overrode the block meant to stop a secret reaching the repository.", hint: "Look for push protection in the action name.", why: "secret_scanning_push_protection.bypass: m-castell pushed the secret anyway. Push protection is the last gate before a secret enters the history, so a bypass is worth a question every time." },
          { id: "o2", type: "line", answer: [4], task: "Tap the line from which anyone on the internet could read the secret.", hint: "Exposure starts with a visibility change, not with an alert.", why: "repo.access by j-arendt on 6 Nov at 16:21: the repository opened to everyone, and with it every commit in its history, the one with the key included." },
          { id: "o3", type: "value", answer: ["public"], task: "The last line reverses a change. Type the visibility the repository had just before it.", hint: "Read previous_visibility on the last line.", why: "It was public for a little over two hours. Making it private again closes the door, but anyone who cloned it in those two hours still has the key." },
          { id: "o4", type: "count", answer: 2, match: "secret_scanning_alert\\.", task: "How many lines did secret scanning write about the alert itself?", hint: "Count the actions that start with the alert's own prefix.", why: "Two: create when the secret was found, public_leak when it became public. The bypass line is push protection, a different part of the feature." },
        ],
        lesson: "The audit log tells you when a secret became readable and who changed it: read repo.access with previous_visibility. Making a repository private again ends the exposure but does not undo it, so the key must die regardless.",
        fieldNote: "Organization owners read this under Settings, Audit log, or stream it to a SIEM. Committing a key is ATT&CK T1552.001 (Credentials In Files). Next step: open the secret scanning alert and read its validity.",
      },
      {
        kind: "anatomy",
        title: "Anatomy of a Secret Scanning Alert",
        teaches: "Reading a secret scanning alert field by field: state versus validity, publicly_leaked, the push protection fields and the locations that stay in the history. It practices the second half of the first reading. On the job it decides whether an alert is a backlog item or an incident.",
        hints: [
          "Two fields sound alike and answer different questions: one is about the alert's workflow, the other about the credential itself.",
          "Read the locations field together with the note on the later commit. A deleted file does not remove an earlier commit.",
        ],
        primer: {
          title: "What the alert answers",
          points: [
            "**state**: the alert's workflow, open or resolved. It says whether someone has dealt with the alert.",
            "**validity**: whether the credential still works: active, inactive or unknown. Active means anyone holding it can use it, so treat it as an incident.",
            "**publicly_leaked**: the secret was seen in a public repository.",
            "An AWS key ID's first four characters name its kind: **AKIA** long-term (an IAM user's key), **ASIA** temporary (from the Security Token Service).",
          ],
          example: {
            label: "Worked example (another secret)",
            lines: [
              "A chat webhook alert: state resolved, validity active.",
              "Someone closed the alert, yet the webhook still works. The alert is closed, the risk is not.",
            ],
          },
        },
        prompt: "This is the alert behind the shader-snippets trail you just read, as Wren found it on 7 November. Scan each field and its note, then read the one-line story.",
        source: "Secret scanning alert #3 · quillfeather/shader-snippets",
        fields: [
          { key: "number", value: "3", label: "Alert" },
          { key: "state", value: "open", label: "Workflow", note: "Nobody has resolved the alert yet. This says nothing about whether the key works." },
          { key: "secret_type_display_name", value: "Amazon AWS Access Key ID", label: "What was found" },
          { key: "secret", value: "AKIAQF7SHDRB8EXAMPLE", label: "The key ID", note: "AKIA: a long-term key of an IAM user. It works until a person deactivates it; it never expires by itself." },
          { key: "validity", value: "inactive", label: "Does it work?", note: "Inactive: the key no longer works. m-castell's lead deactivated it on 6 Nov at 18:40. Active would have made this an incident." },
          { key: "publicly_leaked", value: "true", label: "Seen in public", note: "It was in a public repository for about two hours. Assume it was copied." },
          { key: "push_protection_bypassed", value: "true", note: "Push protection blocked the push and a person overrode it." },
          { key: "push_protection_bypassed_by", value: "m-castell" },
          { key: "first_location_detected.path", value: "tools/bake/config.ini", label: "Where", note: "In commit 9c41e7d of 28 Oct." },
          { key: "locations", value: "1 (commit 9c41e7d)", label: "Still in the history", note: "A commit on 29 Oct deleted the file. The location stays listed, because commit 9c41e7d still holds the key for anyone who reads the history." },
        ],
        summary: "A long-term key was pushed past push protection, sat in a public history for two hours, and is now inactive. The alert is still open, so the next step is CloudTrail: prove nobody used the key during those two hours, then resolve the alert as revoked.",
        fieldNote: "The alert lives under the repository's Security tab, Secret scanning, and in the REST API. Validity checks run for supported providers. Next step: search CloudTrail for the key ID in userIdentity.accessKeyId.",
      },
    ],

    // ── Reading 2: the quiet checks, and the rules that catch them ──
    "aikey-r2": [
      {
        kind: "defuse",
        title: "Arm the Bedrock Rule Pack",
        teaches: "Judging what a Bedrock CloudTrail event means for a stolen-key case: a refused call, the Converse blind spot, a deleted logging setting, an approved model agreement and catalog reads. It practices the stages and the two detection traps of the second reading. On the job it is how a rule pack is tuned before the next leak.",
        hints: [
          "Read each module's state for three things: the event name, the error code if there is one, and whether the address and principal are the studio's own.",
          "Remember what CloudTrail keeps after logging is switched off, and which invocation operations write their own event names rather than InvokeModel.",
        ],
        primer: {
          title: "What the error and the name tell you",
          points: [
            "The published pattern runs: list models, test access with a call built to fail, check prompt logging, enable models, invoke at volume. The bill comes last.",
            "**AccessDeniedException**: not permitted. **ValidationException**: a request parameter is invalid. **ThrottlingException**: too many requests.",
            "Any error that is not about the signature still proves the caller holds a **working** key: AWS checked the signature before it checked permissions.",
            "Converse and ConverseStream write their own event names. DeleteModelInvocationLoggingConfiguration stops prompt logging, while CloudTrail keeps recording the calls.",
          ],
          example: {
            label: "Worked example (another service)",
            lines: [
              "s3:GetObject returns AccessDenied from an unknown address.",
              "The data stayed safe, but the key's signature was valid: someone outside holds a working key. Pull the key's other calls.",
            ],
          },
        },
        prompt: "Wren's Bedrock rule pack is going live. Each module shows one situation from a week of studio logs. Cut the one wire that is the right reading of it before the clock runs out.",
        device: "Rule pack · Bedrock misuse · Quillfeather SIEM",
        seconds: 130,
        rounds: [
          {
            id: "m1",
            state: "Rule BR-01 matches eventName InvokeModel only. Overnight, a key sent 3,900 Converse and ConverseStream calls from 203.0.113.140. BR-01 fired zero times.",
            wires: [
              { id: "a", label: "Raise BR-01's threshold so it stays quiet" },
              { id: "b", label: "Add Converse, ConverseStream and InvokeModelWithResponseStream to BR-01" },
              { id: "c", label: "Move BR-01 to data events, where invocations are logged" },
            ],
            cut: "b",
            hint: "Which event names count as running a model?",
            why: "Converse writes its own event name and leaves no InvokeModel record, so a rule on InvokeModel alone misses half the invocation operations. Bedrock invocations are already management events: there is nothing to move.",
          },
          {
            id: "m2",
            state: "InvokeModel, errorCode AccessDeniedException, signed by the key of svc-art-tools, from 203.0.113.52 in ap-southeast-2. The art tools run from the studio in eu-west-1.",
            wires: [
              { id: "a", label: "Close: a refused call costs nothing and proves nothing" },
              { id: "b", label: "Record that this key can invoke and expect spend soon" },
              { id: "c", label: "Treat it as a working key in outside hands: pull every call it made" },
            ],
            cut: "c",
            hint: "What had to be true for AWS to reach the permission check at all?",
            why: "AccessDeniedException means this key may not invoke that model there. But the signature passed, so someone outside the studio holds the working secret. The model was safe; the key is not. Search all its calls.",
          },
          {
            id: "m3",
            state: "GetModelInvocationLoggingConfiguration, then 40 seconds later DeleteModelInvocationLoggingConfiguration. Same key, an address outside the studio, no change ticket.",
            wires: [
              { id: "a", label: "Nothing lost: CloudTrail still records every call" },
              { id: "b", label: "Prompts and answers stop being stored: restore the setting and hunt the key" },
              { id: "c", label: "Stop CloudTrail too, so the evidence stops changing" },
            ],
            cut: "b",
            hint: "Which record survives the delete, and which one does not?",
            why: "CloudTrail keeps recording who called which model, but the prompts and responses are no longer captured. An outside caller who checks the setting and then deletes it wants the content unseen. Stopping CloudTrail would blind you completely.",
          },
          {
            id: "m4",
            state: "CreateFoundationModelAgreement by role platform-admin, console user agent, from the studio egress, in eu-west-1. Change ticket QF-2275 approves a new image model for the art team today.",
            wires: [
              { id: "a", label: "Escalate: enabling a model is always an attack stage" },
              { id: "b", label: "Note the ticket and close: an approved admin enabled a model at home" },
              { id: "c", label: "Delete the model agreement and lock the admin role" },
            ],
            cut: "b",
            hint: "An event name tells you what happened. What tells you whether it was allowed?",
            why: "The event accepts the offer for a model the account had never used, which is a stage of the pattern when the wrong caller makes it. Here the caller, the place, the Region and a ticket all fit. Same event, different context, different verdict.",
          },
          {
            id: "m5",
            state: "Six ListFoundationModels and GetFoundationModelAvailability calls in two minutes, signed by the key of svc-build-cache, from 198.51.100.73. No invocation yet.",
            wires: [
              { id: "a", label: "Wait: nothing has been spent so far" },
              { id: "b", label: "Close: read-only catalog calls are harmless" },
              { id: "c", label: "Act now: a studio key reads the model catalog from an unknown address" },
            ],
            cut: "c",
            hint: "Where in the pattern do catalog reads sit, and what comes after them?",
            why: "Catalog reads cost nothing, which is why they come first. A build-cache key has no reason to list models, and the address is not the studio's. Acting before the first paid call is the cheapest moment you will get.",
          },
          {
            id: "m6",
            state: "Two Converse calls with errorCode ValidationException, both on amazon.nova-lite-v1:0 and both saying temperature must be at most 1. One: the dialogue tool's key, 192.0.2.10, Boto3, right after a deploy, with a temperature of 3.0. Two: the key of svc-build-cache, 198.51.100.73, Python/3.12 aiohttp/3.10.1, with no deploy anywhere.",
            wires: [
              { id: "a", label: "File both as bugs: the same error on the same model" },
              { id: "b", label: "Fix the deploy's setting, and treat the second call as an access probe" },
              { id: "c", label: "Treat both as probes and deactivate both keys" },
            ],
            cut: "b",
            hint: "The error is the same. Compare who sent each call, from where, with what client, and after what.",
            why: "The first call is the studio's own app, from its own address and client, broken by a new setting. The second is a key that never invokes models, from an outside address and client: a call shaped to fail tells its sender the key works. Same error, different caller.",
          },
        ],
        lesson: "The expensive stage is the last one. Every stage before it is cheap for the caller and visible to you: a refused call still proves a working key, a deleted logging setting hides content but not calls, and a model agreement is judged by who made it and from where.",
        fieldNote: "These are CloudTrail events with eventSource bedrock.amazonaws.com. Abusing a stolen key to run paid models is ATT&CK T1496.004 (Cloud Service Hijacking). Next step for any hit: search the key ID across every service.",
      },
      {
        kind: "hunt",
        title: "One Row per Key, Not per User",
        teaches: "Building a CloudTrail hunt that keeps every invocation operation, counts calls rather than records, and groups by access key ID and source address. It practices the fields part of the second reading. On the job it is the query that shows which key, not which user, is being used from where.",
        hints: [
          "Line 2 must keep all four operations that run a model, and nothing that only reads the catalog or a setting.",
          "For the last line, remember that one IAM user can hold two keys. Group so that a key, not a name, gets its own row.",
        ],
        primer: {
          title: "Filter, filter, group",
          points: [
            "In Microsoft Sentinel, CloudTrail lands in the table `AWSCloudTrail`. The key that signed a call is `UserIdentityAccessKeyId`; the address is `SourceIpAddress`.",
            "`where Column in (\"a\", \"b\")` keeps rows whose value is one of the list. `contains` matches part of a word; `has` matches whole terms only.",
            "`EventTypeName` is `AwsApiCall` for a call and `AwsServiceEvent` for a record AWS writes by itself, such as the end of a stream.",
            "`summarize count() by A, B` gives one row per distinct pair of A and B.",
          ],
          example: {
            label: "A short query on another service",
            lines: [
              "`AWSCloudTrail`",
              "`| where EventName in (\"PutObject\", \"DeleteObject\")`",
              "`| summarize count() by UserIdentityAccessKeyId, SourceIpAddress`",
              "Object writes and deletes, one row per key and address.",
            ],
          },
        },
        prompt: "Wren runs this hunt every Monday. On 10 November it ran at 10:35 over the morning so far: which keys ran models, from which addresses? The studio calls from 192.0.2.10 and its build farm from 198.51.100.20. Build the query a line at a time. Every result is what that line really returns.",
        language: "KQL",
        console: "Logs",
        start: "AWSCloudTrail",
        goal: "one row per access key and source address, counting model invocations",
        tables: [
          {
            name: "AWSCloudTrail",
            note: "CloudTrail records, Bedrock only, 10 Nov 2026 (UTC).",
            columns: ["TimeGenerated", "EventName", "EventTypeName", "UserIdentityUserName", "UserIdentityAccessKeyId", "SourceIpAddress", "AWSRegion", "UserAgent"],
            rows: [
              ["08:55:12", "ListFoundationModels", "AwsApiCall", "svc-art-tools", "AKIAQF7ARTTS2EXAMPLE", "192.0.2.10", "eu-west-1", "Boto3/1.35.2"],
              ["08:58:40", "Converse", "AwsApiCall", "svc-art-tools", "AKIAQF7ARTTS2EXAMPLE", "192.0.2.10", "eu-west-1", "Boto3/1.35.2"],
              ["09:20:03", "InvokeModel", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT1EXAMPLE", "198.51.100.20", "eu-west-1", "Boto3/1.35.2"],
              ["09:40:27", "GetModelInvocationLoggingConfiguration", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.140", "us-east-1", "python-requests/2.32.3"],
              ["09:46:05", "Converse", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.140", "eu-west-1", "python-requests/2.32.3"],
              ["09:47:11", "ConverseStream", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.141", "us-east-1", "python-requests/2.32.3"],
              ["09:47:19", "ConverseStream", "AwsServiceEvent", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.141", "us-east-1", "python-requests/2.32.3"],
              ["10:02:44", "InvokeModel", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT1EXAMPLE", "198.51.100.20", "eu-west-1", "Boto3/1.35.2"],
              ["10:15:30", "InvokeModelWithResponseStream", "AwsApiCall", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.141", "us-east-1", "python-requests/2.32.3"],
              ["10:15:38", "InvokeModelWithResponseStream", "AwsServiceEvent", "svc-qa-bot", "AKIAQF7QABOT4EXAMPLE", "203.0.113.141", "us-east-1", "python-requests/2.32.3"],
              ["10:30:02", "Converse", "AwsApiCall", "svc-art-tools", "AKIAQF7ARTTS2EXAMPLE", "192.0.2.10", "eu-west-1", "Boto3/1.35.2"],
            ],
          },
        ],
        rungs: [
          {
            id: "ops", ask: "Line 2: keep the operations that run a model.",
            choices: [
              { id: "a", text: '| where EventName == "InvokeModel"', why: "Two rows. Converse, ConverseStream and the stream variant of InvokeModel write their own names, so most of the model use is gone.", apply: { op: "where", col: "EventName", test: "eq", value: "InvokeModel" } },
              { id: "b", text: '| where EventName in ("InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream")', right: true, why: "All four invocation operations, nine rows. The catalog read and the logging check drop out.", apply: { op: "where", col: "EventName", test: "in", value: ["InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"] } },
              { id: "c", text: '| where EventName contains "Model"', why: "It keeps ListFoundationModels and GetModelInvocationLoggingConfiguration, which run nothing, and it drops every Converse row, because Converse does not contain the word.", apply: { op: "where", col: "EventName", test: "has", value: "Model" } },
            ],
          },
          {
            id: "calls", ask: "Line 3: keep one record per call.",
            choices: [
              { id: "a", text: '| where UserIdentityUserName == "svc-qa-bot"', why: "Too early to narrow to one user: the art tools key would vanish, and the stream-completion records are still counted as calls.", apply: { op: "where", col: "UserIdentityUserName", test: "eq", value: "svc-qa-bot" } },
              { id: "b", text: '| where EventTypeName == "AwsServiceEvent"', why: "Only the two stream-completion records. They carry tokens, not calls, and non-streamed calls have none.", apply: { op: "where", col: "EventTypeName", test: "eq", value: "AwsServiceEvent" } },
              { id: "c", text: '| where EventTypeName == "AwsApiCall"', right: true, why: "Seven calls. Each streamed call wrote a second record when its stream ended; those two are gone, so nothing is counted twice.", apply: { op: "where", col: "EventTypeName", test: "eq", value: "AwsApiCall" } },
            ],
          },
          {
            id: "group", ask: "Line 4: count the calls per key and address.",
            choices: [
              { id: "a", text: "| summarize count() by UserIdentityAccessKeyId, SourceIpAddress", right: true, why: "Four rows. The QA bot's first key calls only from the build farm; its second key calls from two outside addresses. That second key is the one to ask about.", apply: { op: "summarize", by: ["UserIdentityAccessKeyId", "SourceIpAddress"] } },
              { id: "b", text: "| summarize count() by UserIdentityUserName, SourceIpAddress", why: "svc-qa-bot now seems to call from the build farm and from outside, and you cannot tell which of its two keys to deactivate.", apply: { op: "summarize", by: ["UserIdentityUserName", "SourceIpAddress"] } },
              { id: "c", text: "| summarize count() by AWSRegion", why: "Two rows, and the outside call made in eu-west-1 hides among the studio's own. A Region is a weak signal; a caller can use your home Region.", apply: { op: "summarize", by: ["AWSRegion"] } },
            ],
          },
        ],
        expect: 4,
        lesson: "Keep every invocation operation, keep AwsApiCall only, and group by the access key ID. A user name can hide two keys, and a Region can hide an outside caller.",
        fieldNote: "The same query runs on CloudTrail Lake or Athena with eventname, eventtype and useridentity.accesskeyid. Next step for an unknown key and address: find the key's owner in IAM and its first call from that address.",
      },
    ],

    // ── Reading 3: scope, the bill, the response ──
    "aikey-r3": [
      {
        kind: "worksheet",
        title: "How the Bill Grows",
        teaches: "Counting invocations and pricing tokens from CloudTrail: calls from AwsApiCall records, tokens from the stream-completion records, cost from a price sheet. It practices the token counting part of the third reading. On the job it turns a key incident into a figure that finance and the incident lead understand.",
        hints: [
          "Two kinds of rows share one event name. One kind is the call; the other carries the token counts and points back to its call.",
          "Price input and output tokens separately, per thousand, and add them. A day holds 288 five-minute slices.",
        ],
        primer: {
          title: "Calls, tokens, money",
          points: [
            "A streamed call writes an `AwsApiCall` record and, when the stream ends, an `AwsServiceEvent` record. Count calls on the first kind only.",
            "The token counts, `inputTokens` and `outputTokens`, are on the `AwsServiceEvent` record. `parentRequestId` names the call it belongs to.",
            "Providers price input and output tokens separately, usually per 1,000 or per million tokens. Output is the dearer of the two.",
          ],
          example: {
            label: "Worked example (made-up numbers)",
            lines: [
              "Two calls: 1,000 in and 500 out, then 3,000 in and 1,500 out.",
              "At 0.002 USD in and 0.010 USD out per 1,000: 4 x 0.002 + 2 x 0.010 = 0.028 USD.",
            ],
          },
        },
        prompt: "The hunt found a key calling from outside the studio. Before anyone argues about urgency, Wren wants a number: what does this key spend while it runs? Work it out from five minutes of its records.",
        caption: "CloudTrail export · Bedrock ConverseStream · key AKIAQF7QABOT4EXAMPLE · 10 Nov 2026 10:40 to 10:45 UTC · price sheet for this exercise: input 0.015 USD, output 0.075 USD per 1,000 tokens",
        columns: ["eventTime", "eventType", "requestID", "parentRequestId", "inputTokens", "outputTokens"],
        rows: [
          ["10:40:02", "AwsApiCall", "q-7701", "-", "-", "-"],
          ["10:40:09", "AwsServiceEvent", "s-8801", "q-7701", "2400", "1800"],
          ["10:40:31", "AwsApiCall", "q-7702", "-", "-", "-"],
          ["10:40:58", "AwsApiCall", "q-7703", "-", "-", "-"],
          ["10:41:04", "AwsServiceEvent", "s-8802", "q-7702", "2200", "2000"],
          ["10:41:20", "AwsServiceEvent", "s-8803", "q-7703", "2600", "1900"],
          ["10:42:11", "AwsApiCall", "q-7704", "-", "-", "-"],
          ["10:42:19", "AwsServiceEvent", "s-8804", "q-7704", "2500", "2100"],
          ["10:43:40", "AwsApiCall", "q-7705", "-", "-", "-"],
          ["10:43:47", "AwsApiCall", "q-7706", "-", "-", "-"],
          ["10:44:02", "AwsServiceEvent", "s-8805", "q-7705", "2300", "1700"],
          ["10:44:15", "AwsServiceEvent", "s-8806", "q-7706", "2000", "2500"],
        ],
        questions: [
          { id: "w1", q: "How many model invocations are in these five minutes?", hint: "Count one kind of record only.", answer: ["6"], why: "Six AwsApiCall records. Counting all twelve rows would double the volume." },
          { id: "w2", q: "How many output tokens did they produce in total?", hint: "Add the outputTokens column of the completion records.", answer: ["12000"], why: "1,800 + 2,000 + 1,900 + 2,100 + 1,700 + 2,500 = 12,000 output tokens. The input side adds up to 14,000." },
          { id: "w3", q: "What do these five minutes cost, in USD, at the exercise prices?", hint: "Input: 14 thousands of tokens at 0.015. Output: 12 thousands at 0.075.", answer: ["1.11", "$1.11", "1.11 usd"], why: "14 x 0.015 = 0.21 and 12 x 0.075 = 0.90, so 1.11 USD." },
          { id: "w4", q: "If the key keeps this pace for a full day, what is the bill in USD?", hint: "Multiply the five-minute cost by the number of five-minute slices in a day.", answer: ["319.68", "$319.68", "320"], why: "288 slices x 1.11 = 319.68 USD a day from one caller at a modest pace. Real abuse runs many callers at once, which is why the response cannot wait for the invoice." },
        ],
        fieldNote: "In CloudTrail the counts sit under serviceEventDetails, in the additional entries of the AwsServiceEvent record. Cost Explorer shows the same spend hours later. Next step: total tokens per model and Region for the key's whole window.",
      },
      {
        kind: "pathway",
        title: "Close the Tab in Order",
        teaches: "Containing a leaked long-term key in an order you can undo: deactivate, create a replacement, move and confirm, delete the old key, then narrow its rights and cap its spend. It practices the response order in the third reading. On the job a wrong first move either leaves the key working or breaks a workload with no way back.",
        hints: [
          "Start with the move that makes the copy in the forum post useless, before anything else changes.",
          "Removing the old key belongs after the step that proves the voice tool and its render queue run without it.",
        ],
        primer: {
          title: "Revoke, rotate, scope, quota",
          points: [
            "**Revoke**: set the key Inactive with UpdateAccessKey. Calls signed with it are refused from that moment.",
            "**Rotate**: create a new key, move the application to it, confirm it works. An IAM user holds at most two keys, so the old one comes off last.",
            "**Scope**: only the operations the identity needs, only from the networks it uses. A role with temporary credentials beats a long-term key.",
            "**Quota**: a usage ceiling and a budget alarm, so a stolen key cannot spend without limit.",
          ],
          example: {
            label: "Worked example (a door, not a key)",
            lines: [
              "A badge is reported lost: switch it off at the desk first, issue the new badge, check it opens the right doors, then shred the old one.",
              "Shredding first does not stop a copy that is already in someone's pocket.",
            ],
          },
        },
        prompt: "A modder found a key in a public forum post and reported it: the long-term key of svc-voice-lines, the tool that makes placeholder NPC voices with Amazon Polly. Walk the containment route from the report to the last control. A wrong hop costs a life and says why.",
        goal: "contain the voice tool's key without losing a way back",
        nodes: [
          { id: "report", label: "Report: key in a forum post", sub: "svc-voice-lines · AKIA key", x: 10, y: 50 },
          { id: "deact", label: "Set the key Inactive", sub: "UpdateAccessKey", x: 30, y: 26 },
          { id: "purge", label: "Delete the key now", sub: "DeleteAccessKey", x: 30, y: 76 },
          { id: "post", label: "Get the post taken down", sub: "forum moderators", x: 50, y: 84 },
          { id: "bill", label: "Wait for the month's bill", sub: "Cost Explorer", x: 52, y: 52 },
          { id: "newkey", label: "Create a new key", sub: "CreateAccessKey", x: 50, y: 14 },
          { id: "move", label: "Move the voice tool and confirm it runs", sub: "new key in the vault", x: 72, y: 14 },
          { id: "delold", label: "Delete the old key", sub: "DeleteAccessKey", x: 88, y: 34 },
          { id: "scope", label: "Narrow the policy", sub: "Polly synthesis only, studio networks only", x: 74, y: 60 },
          { id: "ceiling", label: "Set a ceiling", sub: "usage limit and budget alarm", x: 88, y: 84 },
        ],
        edges: [
          ["report", "deact"], ["report", "purge"], ["report", "post"],
          ["deact", "newkey"], ["deact", "purge"], ["deact", "bill"],
          ["newkey", "move"], ["newkey", "delold"],
          ["move", "delold"],
          ["delold", "scope"],
          ["scope", "ceiling"], ["scope", "bill"],
          ["post", "bill"],
        ],
        route: ["report", "deact", "newkey", "move", "delold", "scope", "ceiling"],
        notes: {
          report: "The key is long-term (AKIA) and in a public post. Assume it has been copied.",
          deact: "Inactive: the forum copy is useless now. The voice tool goes quiet with it, which you expected.",
          newkey: "A replacement exists before anything is removed. svc-voice-lines now holds two keys, the most CreateAccessKey allows one IAM user.",
          move: "The voice tool runs on the new key, and you checked it. Nothing honest depends on the old one now.",
          delold: "Now deletion is safe. The old key is gone for good.",
          scope: "The new key may only synthesize speech, only from the studio's networks.",
          ceiling: "A ceiling and an alarm: the next leak, if there is one, has a limit and a bell.",
        },
        traps: {
          purge: "Too early. The nightly voice render queue also signs with this key; delete it now and the queue fails with nothing to fall back on until a new key is built and tested. Deactivate first.",
          post: "Worth doing, but a removed post does not stop a key someone already copied. Kill the key first, then clean up.",
          bill: "The bill arrives after the damage. Waiting for it means finding the abuse at its most expensive point.",
          delold: "Not yet. Delete only after the voice tool and its render queue run on the new key and you have checked them.",
        },
        lesson: "Revoke, rotate, scope, quota. Stop the key first, prove the replacement works, and only then remove the old key, then narrow what the new one may do and how much it may spend.",
        fieldNote: "In IAM the key's status shows Active or Inactive, with its last-used date and service. UpdateAccessKey, CreateAccessKey and DeleteAccessKey each write a CloudTrail record. Next step: check the key's last successful call before it went Inactive.",
      },
    ],

    // ── Drill before the boss: is a spike honest? ──
    "aikey-ac2": [
      {
        kind: "queue",
        title: "Three Spikes, Three Answers",
        teaches: "Separating an authorized spike, a spike by the right principal from the wrong place, and a rule that counted records instead of calls. It practices the look-alikes part of the third reading. On the job the label decides whether you close with a note, escalate, or tune the rule.",
        hints: [
          "Compare the principal, key prefix, source address, Region and model of each alert with what the owner says was scheduled.",
          "If the numbers themselves are wrong, the rule is at fault. Compare the records counted with the calls actually made.",
        ],
        primer: {
          title: "Three labels",
          points: [
            "**Benign true positive**: the rule measured something real, and it was authorized. Close with the evidence, keep the rule.",
            "**True positive**: real, and not authorized. Escalate.",
            "**False positive**: the rule's logic misfired; what it reports did not happen. Tune the rule.",
            "A spike is authorized when the key, the source address, the model and the plan all match. Size never decides it.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: many file downloads by one user. A designer downloads a planned asset archive from the office: benign true positive.",
              "The rule counted each download twice because the proxy logs a retry as a new download: false positive.",
            ],
          },
        },
        prompt: "Three Bedrock alerts from Thursday. Open each one, read the fields and the context, use Verify with IT where you need the owner, and close or escalate it the way Wren would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "02:35", severity: "Medium", rule: "Hourly output tokens far above the principal's usual hour", entity: "loc-batch-runner (role)",
            fields: [
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/loc-batch-runner/night-0418` },
              { k: "accessKeyId", v: "ASIAQF7LOCBT6EXAMPLE" },
              { k: "sourceIPAddress", v: "198.51.100.20 (Quillfeather build farm egress)" },
              { k: "awsRegion", v: "eu-west-1" },
              { k: "requestParameters.modelId", v: "amazon.nova-lite-v1:0" },
              { k: "Output tokens this hour", v: "2,840,000 (usual hour: 40,000)" },
            ],
            context: "The localization team translates quest text into eleven languages before the content patch. The role normally runs small checks during the day.",
            verify: { result: "confirmed", message: "Localization producer: the full translation batch is scheduled tonight 02:00 to 04:00 from the build farm, on the usual model, under ticket QF-2310." },
            answer: "btp",
            why: "The batch role on a temporary key, from the build farm, in eu-west-1, on nova-lite, inside the 02:00 to 04:00 window the producer confirmed. The volume is real and it was planned: benign true positive. Attach QF-2310 to the case.",
          },
          {
            id: "a2", time: "03:10", severity: "High", rule: "Hourly output tokens far above the principal's usual hour", entity: "loc-batch-runner (role)",
            fields: [
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/loc-batch-runner/night-0418` },
              { k: "accessKeyId", v: "ASIAQF7LOCBT6EXAMPLE" },
              { k: "sourceIPAddress", v: "203.0.113.88 (not a Quillfeather range)" },
              { k: "awsRegion", v: "us-east-1" },
              { k: "requestParameters.modelId", v: "anthropic.claude-3-5-sonnet-20240620-v1:0" },
              { k: "Output tokens this hour", v: "1,910,000" },
            ],
            context: "Same role and same session name as the batch, inside the batch's window.",
            verify: { result: "unverified", message: "Localization producer: the batch runs only from the build farm in eu-west-1 on nova-lite. We do not use that model or that address." },
            answer: "esc",
            why: "A ticket that covers the role does not cover this. The session's credentials are used from an outside address, in another Region, on a model the team never uses: the batch's temporary key has been copied. True positive. Escalate and revoke the role's sessions.",
          },
          {
            id: "a3", time: "11:05", severity: "Medium", rule: "Hourly Bedrock invocations per principal far above usual", entity: "svc-art-tools (IAM user)",
            fields: [
              { k: "Records counted this hour", v: "1,240" },
              { k: "eventType AwsApiCall", v: "620" },
              { k: "eventType AwsServiceEvent", v: "620" },
              { k: "eventName", v: "ConverseStream" },
              { k: "sourceIPAddress", v: "192.0.2.10 (Quillfeather studio egress)" },
              { k: "Usual calls per hour", v: "600 to 650" },
            ],
            context: "At 10:30 the art tools switched their client from Converse to ConverseStream. The rule counts every Bedrock record for the principal.",
            answer: "fp",
            why: "There was no spike. 620 calls is a normal hour; the rule counted each stream-completion record as a second call. The rule misfired, so it is a false positive: tune it to count eventType AwsApiCall only.",
          },
        ],
        fieldNote: "In Sentinel the closing classification is True positive, Benign positive or False positive. Benign positive is the portal's name for benign true positive. Next step for an escalation: revoke the role's active sessions, not only its policy.",
      },
    ],
  },
};

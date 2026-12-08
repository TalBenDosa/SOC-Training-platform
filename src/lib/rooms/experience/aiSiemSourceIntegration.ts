import type { RoomExperience } from "./types";

// "Operation Common Key" for the "ai-siem-source-integration" room.
// Script: docs/campaign/123-ai-siem-source-integration.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Garrowby Media and Ines Carvalho, SOC lead, as in the readings and graded tasks.
// Signature: bringing AI sources into the SIEM so they can be joined. Which source carries which field,
// how each names the user, the time and the request, and which common key ties a prompt in one source to
// the action in another (the "Prompt to Download" pathway walks that key across a third system).
// Game mix: defuse + pathway + rush (arcade), plus reader x2, worksheet x2, sort and queue.
// Advanced room: every primer is folded.
// Lab data differs from the graded tasks:
// - The rush on what is logged without a switch never shows a Bedrock card; it uses CloudTrail event
//   history, S3, Lambda, IAM, AWS Config Regions, Entra, Key Vault, Activity log, the gateway, Purview (q1).
// - The defuse works on the collector's configuration, with no worked timeline: no window times, no
//   indexing times, no 15-minute schedule (q2).
// - The pathway joins a Copilot prompt to a SharePoint download in OfficeActivity for Kasper Arendse of the
//   podcast studio, never an invocation log, never Pia Okafor, never the Claude table (la2, f1).
// - The readers follow the podcast transcriber role (gm-podcast-transcriber) on 11 November, Converse
//   and Nova Lite; the graded records are the newsroom summarizer, ConverseStream and Claude Sonnet 4 on
//   17 November (la1, la2). The role-to-CloudTrail key pair of la2 is never named in any lab.
// - The clocks worksheet times a test account on 9 November and shows each feed's road as labeled data
//   (m1 is recall; shown, never asked). The offset that misleads is +01:00 on the Claude table, not a case
//   problem (la2 asks about case).
// - The plan sort uses other tables (sign-ins, gateway tokens, proxy, firewall, debug logs); the graded
//   proposal moves the invocation table (q3). The freshness worksheet shows the gateway feed's onboarding
//   record as data on another case (o1 is never asked).
// - The boss drill queue judges three gateway diagnostic-setting alerts that do not mirror the graded pair:
//   a ticket that covers another resource while logging stays off, a rule matching a storage account (rule
//   misfire), and an Azure Policy remediation that rewrote the setting with no gap (ac1, ac2).

const ACCOUNT = "111122223333";

export const AI_SIEM_SOURCE_INTEGRATION: RoomExperience = {
  roomId: "ai-siem-source-integration",
  codename: "Operation Common Key",
  theme: "commonkey",
  handler: { name: "Ines Carvalho", role: "SOC Lead, Garrowby Media" },
  briefing: [
    "Garrowby Media. A newsroom, a podcast studio and an advertising team, all using AI in their own way.",
    "Five AI feeds arrive in the SIEM. Each one names people, clocks and requests in its own words.",
    "No rule can follow one journalist from a prompt in one feed to an action in another.",
    "Ines Carvalho wants the common key found, the feeds kept alive, and the logging switch watched.",
  ],
  mission: "Map how each AI feed reaches the SIEM, keep a pull job from losing records, walk one person across feeds on the key they share, read the model call's two records, decide what to keep, and judge changes to logging.",
  estimate: "~55 min",
  look: { primary: "#fed7aa", secondary: "#67e8f9", warn: "#ef4444" },
  scene: "facilitycommonkey",
  layout: "facility",
  stations: [
    {
      id: "roads",
      label: "Five Roads In",
      topic: "The source map · collection methods · logging switched on at the source · the pull job",
      tagline: "How each feed gets here",
      building: "archive",
      taskIds: ["aisiem-r1", "aisiem-q1", "aisiem-q2"],
    },
    {
      id: "keys",
      label: "Keys, Names and Clocks",
      topic: "Normalization · entity keys · shaping names · event time in UTC · feed delay",
      tagline: "Same person, five spellings",
      building: "lab",
      taskIds: ["aisiem-r2", "aisiem-m1"],
    },
    {
      id: "records",
      label: "Two Records, One Call",
      topic: "The CloudTrail event · the invocation log record · streaming events · the join",
      tagline: "Put the call back together",
      building: "office",
      taskIds: ["aisiem-la1", "aisiem-la2", "aisiem-f1"],
    },
    {
      id: "keep",
      label: "What to Keep",
      topic: "Bodies or metadata · table plans · connector health, freshness and volume",
      tagline: "Pay for what rules read",
      building: "vault",
      taskIds: ["aisiem-r3"],
    },
    {
      id: "switch",
      label: "The Logging Switch",
      topic: "Disable or Modify Cloud Log · true positive and benign true positive · the onboarding runbook · plans and rules",
      tagline: "Who changed the record, and did it come back?",
      building: "control",
      taskIds: ["aisiem-ac1", "aisiem-ac2", "aisiem-o1", "aisiem-q3"],
      boss: true,
    },
  ],
  personas: {
    "aisiem-q1": { name: "Ines Carvalho", role: "SOC Lead", line: "One table is empty for a whole Region. Tell me why before anyone opens a ticket." },
    "aisiem-q2": { name: "Ines Carvalho", role: "SOC Lead", line: "Walk me through what our pull job does with this one." },
    "aisiem-m1": { name: "Ines Carvalho", role: "SOC Lead", line: "Fill in the source map with me. Every feed, its road, its key." },
    "aisiem-la1": { name: "Ines Carvalho", role: "SOC Lead", line: "Here is the first record. Read only what it says." },
    "aisiem-la2": { name: "Ines Carvalho", role: "SOC Lead", line: "Same call, second record. What does this one add?" },
    "aisiem-f1": { name: "Ines Carvalho", role: "SOC Lead", line: "Five chats that morning. I need the one that belongs on the timeline." },
    "aisiem-ac1": { name: "Ines Carvalho", role: "SOC Lead", line: "The logging rule fired over the weekend. Work it through." },
    "aisiem-ac2": { name: "Ines Carvalho", role: "SOC Lead", line: "The same rule again, a few days later. Same questions, please." },
    "aisiem-o1": { name: "Ines Carvalho", role: "SOC Lead", line: "A new feed is coming. Lay out the steps in the order we do them." },
    "aisiem-q3": { name: "Ines Carvalho", role: "SOC Lead", line: "Our data engineer has a plan to cut the bill. Check it." },
  },
  briefings: {
    // ── Reading 1: five feeds, five roads ──
    "aisiem-r1": [
      {
        kind: "rush",
        title: "On Record Already, or Needs a Switch?",
        teaches: "Telling records a platform writes without any setup from records that exist only after someone turns logging on at the source, and noticing settings that hold for one Region only. It practices the first half of the first reading. On the job it is the first question when a SIEM table is empty.",
        hints: [
          "Ask whether the platform writes this record for every customer from day one, or whether someone has to create a setting, a selector or a flow log first.",
          "Platform audit of control-plane changes usually exists by default. Detailed records of use, and copies sent to a workspace, usually need a switch, and many AWS switches are per Region.",
        ],
        primer: {
          title: "Collection cannot fetch what was never written",
          fold: true,
          points: [
            "A connector or a job can only move records that the source wrote. If the source never wrote them, the SIEM table stays empty and nothing errors.",
            "Many sources write a **default record** (who changed what) and an **optional record** (detail of use) that someone must switch on.",
            "Some switches are **regional**: turned on in one Region, they do nothing for another.",
            "Some feeds start at the moment they are switched on and **do not backfill** earlier activity.",
          ],
          example: {
            label: "Worked example (not in the game)",
            lines: [
              "Amazon RDS: creating a database is in the default audit trail.",
              "The SQL statements run inside it appear only after database activity logging is switched on for that instance.",
            ],
          },
        },
        prompt: "Ines is checking the SOC's assumptions before the source map is signed off. Each card is a record. Call it fast: is it on record without any setup, or does someone have to switch something on first? Wrong calls explain themselves.",
        seconds: 80,
        target: 10,
        trueLabel: "On record already",
        falseLabel: "Needs a switch first",
        cards: [
          { id: "c1", text: "IAM CreateAccessKey, seen in CloudTrail Event history of an account with no trail", answer: true, why: "Event history keeps the last 90 days of management events with no trail at all. A trail is needed only to keep them longer or send them somewhere." },
          { id: "c2", text: "s3:GetObject reads on the podcast archive bucket, in a trail that records management events only", answer: false, why: "Object reads are data events. A trail records them only after a data event selector is added." },
          { id: "c3", text: "AWS Config resource history in eu-central-1, when the recorder was only set up in eu-west-1", answer: false, why: "The AWS Config recorder is regional. A Region without its own recorder has no history to collect." },
          { id: "c4", text: "Azure Activity log entries for a resource group, viewed in the portal", answer: true, why: "The Activity log is written for every subscription by default and kept for 90 days. Sending it to a workspace is a separate setting." },
          { id: "c5", text: "Model name and token counts in ApiManagementGatewayLlmLog, for a gateway created last week", answer: false, why: "Nothing reaches that table until a diagnostic setting sends the gateway's generative AI category to the workspace." },
          { id: "c6", text: "Prompt and completion text in the gateway logs, once the diagnostic setting exists", answer: false, why: "Message text is a second switch, set per API. The diagnostic setting alone gives metadata such as tokens and model." },
          { id: "c7", text: "Copilot interaction audit records in Microsoft Purview, in a tenant where nobody changed audit settings", answer: true, why: "Microsoft 365 auditing is on by default, and Copilot interactions are among the audited activities." },
          { id: "c8", text: "Claude activity from the week before the Compliance API was first enabled", answer: false, why: "The feed starts recording when the API is enabled. Earlier activity never comes back." },
          { id: "c9", text: "lambda:Invoke of the subtitle function, in a management-only trail", answer: false, why: "Running a function is a data event. A management-only trail does not hold it." },
          { id: "c10", text: "Key Vault secret reads in the Log Analytics workspace, for a vault with no diagnostic setting", answer: false, why: "Key Vault writes its audit events to a workspace only through a diagnostic setting." },
          { id: "c11", text: "s3:PutBucketLogging on the website bucket, in a default trail", answer: true, why: "Changing a bucket's logging configuration is control-plane work, a management event." },
          { id: "c12", text: "VPC flow records for the studio's new VPC", answer: false, why: "Flow logs exist only after a flow log is created for the VPC, subnet or interface." },
          { id: "c13", text: "Entra ID sign-in logs in the Sentinel workspace, before any connector or diagnostic setting", answer: false, why: "Entra keeps sign-ins in its own portal. Copies reach a workspace only through a diagnostic setting." },
          { id: "c14", text: "iam:AttachRolePolicy on the transcriber role, in a default trail", answer: true, why: "Every IAM change is a management event, recorded by default." },
        ],
        lesson: "Before blaming the connector, ask whether the source ever wrote the record. Default audit of changes is usually there; detail of use, message text and copies to a workspace usually wait for a switch, and an AWS switch often covers one Region only.",
        fieldNote: "When a SIEM table has no rows for one account or Region, check the source's own logging settings for that account and Region first, then the connector. The connector cannot fix a record that was never written.",
      },
      {
        kind: "defuse",
        title: "Keep the Collector from Losing Records",
        teaches: "Configuring a scheduled API pull so that windows tile with no gap, late-indexed activities are not lost, full pages are followed and retries do not double rows. It practices the pull-job part of the first reading. On the job you review exactly these settings when a pulled feed looks thin.",
        hints: [
          "Read each module's state for what the job does at a window's edge, or what happens after a full page or a retry.",
          "Ask what the vendor documents about indexing delay, page size, retries and identifiers, and pick the wire that follows that guidance.",
        ],
        primer: {
          title: "How a pull job stays whole",
          fold: true,
          points: [
            "A pull job asks for one **time window** at a time: a lower bound (`created_at.gte`) and an upper bound (`created_at.lt`).",
            "A record is not always queryable the moment it happens. The upper bound must leave room for that delay.",
            "Windows must **tile**: each new lower bound equals the previous upper bound, so there is no gap and no overlap.",
            "A response has a page limit. A full page means more pages may remain in the same window.",
            "A retry can return a record a second time, so store it once by its unique id.",
          ],
          example: {
            label: "Worked example (a mail-audit API, not this feed)",
            lines: [
              "Window A: `gte 08:00`, `lt 08:05`. Window B: `gte 08:05`, `lt 08:10`. Every instant belongs to exactly one window.",
              "If window B started at `08:05:01`, a message stamped `08:05:00.5` would belong to no window at all.",
            ],
          },
        },
        prompt: "Garrowby's Claude collector is on the bench. Each module shows one thing the job does today. Cut the one wire that fixes it before the timer runs out.",
        device: "Claude activity collector · scheduled job",
        seconds: 100,
        rounds: [
          {
            id: "m1",
            state: "Config: created_at.lt is set to the time the run starts. The vendor documents that activities become queryable within 1 minute of happening.",
            wires: [
              { id: "a", label: "Run the job more often" },
              { id: "b", label: "Set created_at.lt at least 1 minute before the run starts" },
              { id: "c", label: "Add a second collector in another Region" },
            ],
            cut: "b",
            hint: "The problem is at the edge of each window, not how often windows come.",
            why: "Activities become queryable up to a minute after they happen. Setting the upper bound back gives every activity time to be indexed before its window is read. Running more often only adds more window edges.",
          },
          {
            id: "m2",
            state: "A busy morning: the response holds 5,000 activities and says more remain. The job stores them and moves on to the next window.",
            wires: [
              { id: "a", label: "Request the next page of the same window first" },
              { id: "b", label: "Make the next window twice as long" },
              { id: "c", label: "Store each activity twice to be safe" },
            ],
            cut: "a",
            hint: "5,000 is the most one page can hold.",
            why: "A page holds at most 5,000 activities. A full page with more remaining means the rest of this window has not been read. Follow the pages to the end before moving the window.",
          },
          {
            id: "m3",
            state: "One run timed out and was retried. The SIEM now shows pairs of rows with the same activity id, and a chat count doubled.",
            wires: [
              { id: "a", label: "Stop retrying failed runs" },
              { id: "b", label: "Shift every window back one minute" },
              { id: "c", label: "Deduplicate on the activity id" },
            ],
            cut: "c",
            hint: "The retry is right to happen. The problem is what gets stored.",
            why: "Retries are how a job recovers, and a retry can deliver the same activity again. The id is unique per activity, so store each id once. Dropping retries would lose whole windows.",
          },
          {
            id: "m4",
            state: "Each new window starts one second after the previous created_at.lt, \"so nothing is read twice\".",
            wires: [
              { id: "a", label: "Start the next window at the previous created_at.lt exactly" },
              { id: "b", label: "Keep the extra second and add a retry" },
              { id: "c", label: "Overlap windows by a minute and stop deduplicating" },
            ],
            cut: "a",
            hint: "The upper bound is exclusive and the lower bound is inclusive.",
            why: "created_at.lt excludes its own instant and created_at.gte includes it, so reusing the same value tiles the windows exactly. The extra second is a gap no run ever reads.",
          },
          {
            id: "m5",
            state: "A producer's address changed from d.faraday@garrowbymedia.example to d.faraday-tongeren@garrowbymedia.example. Every report now shows that person's Claude history as two people.",
            wires: [
              { id: "a", label: "Join on actor.ip_address instead" },
              { id: "b", label: "Join on actor.user_id instead" },
              { id: "c", label: "Lower-case actor.email_address" },
            ],
            cut: "b",
            hint: "Look for the actor field that does not change when an address does.",
            why: "The vendor names actor.user_id as the primary join key because it stays the same when an email address changes. An office address is shared by many people, and lower-casing cannot turn one address into another.",
          },
        ],
        lesson: "A pulled feed is only as whole as its job: an upper bound set back in time, windows that tile, every page read, every id stored once, and a stable key for the person.",
        fieldNote: "When a pulled feed looks thin, read the job's code or config for these five settings before blaming the vendor. Then add a freshness check, because no connector health table watches a job you wrote yourself.",
      },
    ],

    // ── Reading 2: keys, names and clocks ──
    "aisiem-r2": [
      {
        kind: "pathway",
        title: "From a Prompt to a Download",
        teaches: "Walking one person from a record in one source to an action in another, on a key both sources hold for the same entity, shaped into one form, inside a time window wide enough for both feeds. It practices the entity keys and names and clocks parts of the second reading. On the job it is how every cross-source timeline is built.",
        hints: [
          "Start from the field that names a person in the first table. Workload fields and shared addresses cannot single out one person.",
          "Before you compare names from two systems, put them in one form. Then match on a window of time, not on an exact second.",
        ],
        primer: {
          title: "Join on the entity, not on what looks similar",
          fold: true,
          points: [
            "An **entity key** is the field that identifies a thing (a person, a workload, a credential, an address) in one source. Two sources join only where both hold a key for the same entity.",
            "Systems spell the same value differently. Shape both sides to one form before comparing.",
            "An address shared by many people can **confirm** a match made on a person key. It cannot make one.",
            "Feeds stamp different moments and arrive at different speeds. Join inside a time window, never on equal timestamps.",
            "In the gateway table one long exchange can be split into 32 KB rows. CorrelationId ties those rows together.",
          ],
          example: {
            label: "Worked example (a VPN log and a badge log, not in the game)",
            lines: [
              "VPN: `user=J.Doe@corp.example`. Badge: `holder=j.doe@corp.example`. Shaped to one form, they match.",
              "Both rows also show the same office address: that confirms the match, it did not make it.",
            ],
          },
        },
        prompt: "Wednesday 11 November. Kasper Arendse in the podcast studio asked Copilot about the Q4 rights list at 13:52 UTC, and the file was downloaded from SharePoint at 14:06 UTC. Ines wants the two rows joined the way a rule would do it. Hop from field to field. A wrong hop costs a life and says why.",
        goal: "Reach the download row from the Copilot prompt",
        nodes: [
          { id: "copilot", label: "Copilot prompt", sub: "CopilotActivity · 13:52 UTC", x: 10, y: 50 },
          { id: "actor", label: "ActorName", sub: "k.arendse@garrowbymedia.example", x: 30, y: 30 },
          { id: "appid", label: "AppIdentity", sub: "the Copilot application", x: 30, y: 66 },
          { id: "srcip", label: "SrcIpAddr", sub: "198.51.100.40 · studio egress", x: 30, y: 88 },
          { id: "exact", label: "Compare as written", sub: "ActorName == UserId", x: 50, y: 12 },
          { id: "lower", label: "tolower() on both sides", sub: "one form for both names", x: 50, y: 40 },
          { id: "userid", label: "UserId", sub: "OfficeActivity · K.Arendse@GarrowbyMedia.example", x: 68, y: 28 },
          { id: "clientip", label: "ClientIP", sub: "OfficeActivity · 198.51.100.40", x: 60, y: 84 },
          { id: "sametime", label: "Same second", sub: "TimeGenerated equal on both rows", x: 86, y: 12 },
          { id: "window", label: "30-minute window", sub: "wider than the slower feed's delay", x: 84, y: 48 },
          { id: "download", label: "FileDownloaded", sub: "OfficeActivity · 14:06 UTC · RightsList-Q4.xlsx", x: 88, y: 80 },
        ],
        edges: [
          ["copilot", "actor"], ["copilot", "appid"], ["copilot", "srcip"],
          ["actor", "exact"], ["actor", "lower"],
          ["exact", "userid"], ["lower", "userid"],
          ["srcip", "clientip"], ["clientip", "download"],
          ["userid", "sametime"], ["userid", "window"],
          ["sametime", "download"], ["window", "download"],
        ],
        route: ["copilot", "actor", "lower", "userid", "window", "download"],
        notes: {
          copilot: "The prompt row. It carries a person, a workload, an address and a time. Only one of them is a person key.",
          actor: "ActorName names the person who used the assistant. This is the person key on the Copilot side.",
          lower: "The two feeds write it in different case here. Shaped to one form, they can be compared.",
          userid: "UserId in OfficeActivity names the person who acted on the file. Same entity, same person: the key holds on both sides.",
          window: "The prompt and the download are minutes apart, and the two feeds arrive at different speeds. A window wider than the slower feed's delay keeps the pair together.",
          download: "Joined: the prompt and the download belong to the same person, fourteen minutes apart. The shared studio address now confirms it.",
        },
        traps: {
          appid: "AppIdentity names the Copilot application, a workload. Every user's prompts carry the same value, so it cannot pick out one person.",
          srcip: "The studio's egress address is shared by everyone in the studio. Joining on it pairs Kasper's prompt with every colleague's download.",
          clientip: "An address shared by a whole site can only confirm a match made on a person key. On its own it joins strangers.",
          exact: "As written, the two names do not match character for character, so the join returns nothing and nobody notices.",
          sametime: "A prompt and the action that follows it are minutes apart, and each feed stamps its own moment. Equal seconds almost never happen.",
        },
        lesson: "Join on a key both sources hold for the same entity, shape it to one form first, give it a time window wider than the slowest feed, and use the address only to confirm.",
        fieldNote: "In KQL: `CopilotActivity | extend u = tolower(ActorName) | join kind=inner (OfficeActivity | extend u = tolower(UserId)) on u`, then keep pairs whose times fall inside the window. Add the address as a confirming column, not as a join key.",
      },
      {
        kind: "reader",
        title: "Read One Invocation Record",
        teaches: "Reading a Bedrock model invocation log record: which fields Bedrock fills in, which identifies the workload, where the request body sits, and which field the calling application controls. It practices the reading's two Bedrock records part. On the job it tells you whether a model call can ever be tied to a person.",
        hints: [
          "The caller is inside identity. An assumed-role ARN reads role name first, then session name.",
          "Almost every field here is written by Bedrock itself. Look for the one object whose keys and values were chosen by the transcriber's own developers.",
        ],
        primer: {
          title: "What an invocation record holds",
          fold: true,
          points: [
            "Bedrock writes one record per model call when invocation logging is on: time, account, Region, operation, model, the caller's ARN and token counts.",
            "The request and response bodies sit under `input` and `output`. Large bodies go to S3 as separate objects.",
            "An ARN of the form `assumed-role/<role>/<session>` names a workload session. Whether a person sits behind it depends on what the application chose to send.",
          ],
          example: {
            label: "Worked example (made-up record)",
            lines: [
              "`\"arn\": \"arn:aws:sts::444455556666:assumed-role/hr-bot/run-7\"`: role hr-bot, session run-7. A workload.",
              "`\"operation\": \"Converse\"`, `\"modelId\": \"model-x\"`: what was called, and which model.",
            ],
          },
        },
        prompt: "Ines pulls one record from Garrowby's invocation table: the podcast transcriber summarizing an episode on 11 November. Read it, then answer each objective from the record itself.",
        source: `BedrockInvocation_CL · account ${ACCOUNT} · eu-west-1 · 11 Nov 2026 (UTC)`,
        header: ["{"],
        lines: [
          '  "schemaType": "ModelInvocationLog",',
          '  "schemaVersion": "1.0",',
          '  "timestamp": "2026-11-11T16:20:31Z",',
          `  "accountId": "${ACCOUNT}",`,
          '  "region": "eu-west-1",',
          '  "requestId": "b4e2a9d0-6c13-4f7e-8a25-EXAMPLE90210",',
          '  "operation": "Converse",',
          '  "modelId": "amazon.nova-lite-v1:0",',
          `  "identity": { "arn": "arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch" },`,
          '  "requestMetadata": { "app": "podcast-transcriber", "episode": "ep-0412" },',
          '  "input": { "inputContentType": "application/json", "inputBodyJson": { "messages": [ "...episode transcript..." ] }, "inputTokenCount": 9120 },',
          '  "output": { "outputContentType": "application/json", "outputBodyJson": { "output": "...summary..." }, "outputTokenCount": 1488 }',
          "}",
        ],
        notes: {
          2: "timestamp: when Bedrock handled the call, in UTC.",
          3: "accountId: the AWS account. Every call Garrowby makes carries the same value.",
          4: "region: where the call ran. Invocation logging is configured per Region.",
          6: "operation: the API that was called.",
          7: "modelId: the model that answered.",
          12: "The end of the record.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [8], task: "Tap the line that names the caller.", hint: "Look for an ARN.", why: "identity.arn names the role session that signed the call." },
          { id: "o2", type: "value", answer: ["gm-podcast-transcriber"], task: "Type the role name from that ARN.", hint: "It sits between assumed-role/ and the next slash.", why: "In assumed-role/ROLE/SESSION the middle part is the role. It identifies the transcriber application, not a member of staff." },
          { id: "o3", type: "line", answer: [10], task: "Tap the line that holds the text sent to the model.", hint: "The request side of the call.", why: "input.inputBodyJson holds the request body. This is where an investigator reads what was asked, when invocation logging is on." },
          { id: "o4", type: "line", answer: [9], task: "Tap the line whose keys and values the transcriber's developers chose.", hint: "Bedrock fills in everything else.", why: "requestMetadata is passed in by the caller. Here it carries an app name and an episode, and no person, so this call cannot be tied to anyone until the developers add one." },
        ],
        lesson: "An invocation record tells you which workload called which model, with what body and how many tokens. It names a person only if the application put one in the field it controls.",
        fieldNote: "When a model call in an investigation has no person, check this record's caller-supplied object first. If it is empty, the fix is in the application, and the SOC asks its developers to send the end user with every call.",
      },
      {
        kind: "worksheet",
        title: "Five Clocks, One Test",
        teaches: "Checking that every feed's event time is in UTC and measuring how late each feed arrives, so a correlation window is wide enough. It practices the names and clocks part of the second reading, with each feed's road shown as data. On the job you run this test whenever a feed is added.",
        hints: [
          "Read the end of each event time. Z means UTC; a plus or minus offset means local time.",
          "A feed's delay is the gap between its event time, read in UTC, and the time it arrived. The longest delay sets the window's floor.",
        ],
        primer: {
          title: "Event time, arrival time, one clock",
          fold: true,
          points: [
            "**Event time** is when the thing happened. **TimeGenerated** is when the source created the record. `ingestion_time()` is when the row reached the workspace: that is the arrival time.",
            "Before comparing two event times, make sure both are UTC. `Z` at the end means UTC. `+01:00` means one hour ahead of UTC.",
            "A correlation window must be wider than the slowest feed's delay, or a late row misses its partner.",
          ],
          example: {
            label: "Worked example (made-up feed)",
            lines: [
              "Event `2026-03-02T09:30:00+02:00` is `07:30:00Z`. Arrived `07:36:00Z`: a 6-minute delay.",
            ],
          },
        },
        prompt: "Monday 9 November. Ines did one test action in each AI tool with the account soc-test01 and noted when each record reached Sentinel. Work out what a join across these tables must allow for. Times are UTC unless the cell shows an offset.",
        caption: "Test records for soc-test01 · Monday 9 November 2026",
        columns: ["Table", "Arrives by", "Event time as written", "ingestion_time() (UTC)"],
        rows: [
          ["CopilotActivity", "Microsoft-managed delivery", "2026-11-09T10:00:05Z", "2026-11-09T10:24:05Z"],
          ["AWSCloudTrail", "Trail files in S3, read by the AWS connector", "2026-11-09T10:02:00Z", "2026-11-09T10:07:00Z"],
          ["BedrockInvocation_CL", "Invocation logs forwarded from S3", "2026-11-09T10:02:00Z", "2026-11-09T10:05:00Z"],
          ["ApiManagementGatewayLlmLog", "Diagnostic setting", "2026-11-09T10:04:30Z", "2026-11-09T10:06:30Z"],
          ["ClaudeActivity_CL", "Scheduled API pull", "2026-11-09T11:05:10+01:00", "2026-11-09T10:09:10Z"],
        ],
        questions: [
          { id: "tz", q: "Which table's event time is written in a local offset, not in UTC?", hint: "Find the event time that does not end in Z.", answer: ["ClaudeActivity_CL", "ClaudeActivity"], why: "Its event time ends +01:00. A parser in the pull job converted it to local time. Compared as written with the other tables, it looks an hour later than it was." },
          { id: "lag", q: "Read that row's event time in UTC. How many minutes passed between the event and its arrival?", hint: "Subtract one hour from the event time first.", answer: ["4"], why: "11:05:10 at +01:00 is 10:05:10 UTC. It arrived at 10:09:10 UTC." },
          { id: "slow", q: "How many minutes did the slowest table take to arrive?", hint: "Work out each row's gap between event time and ingestion_time().", answer: ["24"], why: "The Copilot record happened at 10:00:05 and arrived at 10:24:05. Every other feed took under ten minutes." },
          { id: "floor", q: "A scheduled rule joins two of these tables inside a window. Which table's delay sets the smallest width the window can have?", hint: "The window must outlast the slowest arrival.", answer: ["CopilotActivity"], why: "A rule that runs before the slowest feed's row arrives finds no partner. A window narrower than that delay misses pairs that involve that table." },
        ],
        fieldNote: "In KQL, compare event times only after converting both to UTC, for example with todatetime() on an ISO string with its offset. Re-run this test after any change to a parser or a collection job.",
      },
    ],

    // ── Drill before the graded records: count calls in a CloudTrail export ──
    "aisiem-la1": [
      {
        kind: "reader",
        title: "Calls, Completions and Catalog Reads",
        teaches: "Reading a CloudTrail export of Bedrock events: separating model invocations from other Bedrock operations, a streaming call's start from its completion, and a person's session from an application's. It practices the streaming and ARN parts of the second reading. On the job it keeps call counts and caller lists honest.",
        hints: [
          "Each line shows eventType, then the operation. Only some operations send text to a model.",
          "A streaming operation writes one line when it starts and another when its stream ends. The role and session at the end of each ARN tell an application from a person.",
        ],
        primer: {
          title: "Three kinds of Bedrock line",
          fold: true,
          points: [
            "**Invocations** send text to a model: InvokeModel, InvokeModelWithResponseStream, Converse, ConverseStream.",
            "Other Bedrock operations, such as listing the model catalog, never touch a model.",
            "A streaming invocation writes two events with the same eventName. `eventType` tells them apart: `AwsApiCall` and `AwsServiceEvent`.",
          ],
          example: {
            label: "Worked example (made-up lines)",
            lines: [
              "`AwsApiCall, ConverseStream` then `AwsServiceEvent, ConverseStream`: one call, two lines.",
              "`AwsApiCall, GetFoundationModel`: a catalog read, no model call.",
            ],
          },
        },
        prompt: "Ines exports two minutes of Bedrock events from 11 November, when the podcast transcriber was busy and a data scientist was testing. Answer each objective from the lines themselves.",
        source: `AWSCloudTrail export · eventSource bedrock.amazonaws.com · account ${ACCOUNT} · 11 Nov 2026 16:20 to 16:22 UTC`,
        header: ["eventTime, eventType, eventName, userIdentity.arn, requestParameters"],
        lines: [
          `16:20:31, AwsApiCall, Converse, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, {"modelId": "amazon.nova-lite-v1:0"}`,
          `16:20:44, AwsApiCall, ConverseStream, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, (collapsed)`,
          `16:20:58, AwsServiceEvent, ConverseStream, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, (collapsed)`,
          `16:21:05, AwsApiCall, ListFoundationModels, arn:aws:sts::${ACCOUNT}:assumed-role/gm-data-science/r.bexley, (collapsed)`,
          `16:21:19, AwsApiCall, Converse, arn:aws:sts::${ACCOUNT}:assumed-role/gm-data-science/r.bexley, (collapsed)`,
          `16:21:30, AwsApiCall, ConverseStream, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, (collapsed)`,
          `16:21:52, AwsServiceEvent, ConverseStream, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, (collapsed)`,
          `16:22:03, AwsApiCall, InvokeModel, arn:aws:sts::${ACCOUNT}:assumed-role/gm-podcast-transcriber/svc-transcriber-batch, (collapsed)`,
        ],
        notes: {
          0: "A Converse call by the transcriber. Not streamed, so it has one line only. Its requestParameters hold the model ID and nothing else: no prompt, no answer.",
          2: "The end of the stream that started at 16:20:44. It closes a call, it is not a new one.",
          3: "A catalog read by a person's session. It lists models and sends nothing to any of them.",
          6: "The end of the stream that started at 16:21:30.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 5, match: "AwsApiCall, (InvokeModel|Converse)", task: "How many model invocations does this export hold?", hint: "Count call starts of operations that send text to a model.", why: "Five: one InvokeModel, two ConverseStream starts and two Converse. The two stream endings close calls already counted, and the catalog read is not an invocation." },
          { id: "o2", type: "count", answer: 2, match: "AwsServiceEvent", task: "How many lines only mark the end of a stream?", hint: "Look at eventType.", why: "Two lines have eventType AwsServiceEvent. Counting them as calls would inflate the transcriber's volume." },
          { id: "o3", type: "line", answer: [4], task: "Tap the one invocation made in a session named after a person.", hint: "Read the session name at the end of the ARN, and make sure the line is an invocation.", why: "The gm-data-science role in session r.bexley sent a Converse call. The line before it is the same session reading the catalog, which is not an invocation." },
        ],
        lesson: "Count call starts of invocation operations, and nothing else. Then read the session name: an application's session and a person's session lead to very different owners.",
        fieldNote: "In Microsoft Sentinel's AWSCloudTrail table, filter on EventSource == \"bedrock.amazonaws.com\", EventTypeName == \"AwsApiCall\" and the four invocation EventName values before counting.",
      },
    ],

    // ── Reading 3: what to keep, and how to know a feed is alive ──
    "aisiem-r3": [
      {
        kind: "sort",
        title: "Which Plan for Which Table?",
        teaches: "Placing log data on the Azure Monitor table plan that fits how it is used: continuous detection, incident searches, or rare compliance reads. It practices the table plans part of the third reading. On the job it is how a SOC cuts its bill without silencing a rule.",
        hints: [
          "Ask first whether any detection rule reads the data on a schedule.",
          "If no rule reads it, ask how often a person does: during incidents, or once a year for an audit.",
        ],
        primer: {
          title: "Three plans, three uses",
          fold: true,
          points: [
            "Data that rules run on continuously belongs where real-time detection works.",
            "Data that people search during troubleshooting and incidents can sit on a cheaper plan.",
            "Verbose, rarely read audit and compliance data goes on the cheapest plan.",
          ],
          example: {
            label: "The plan table, as Microsoft documents it",
            lines: [
              "Analytics · high-value data for continuous monitoring and real-time detection · alerts: supported",
              "Basic · medium-touch data for troubleshooting and incident response · alerts: simple log alerts",
              "Auxiliary · low-touch data, verbose logs, audit and compliance · alerts: not supported",
            ],
          },
        },
        prompt: "Ines is splitting Garrowby's tables across plans. Put each data set on the plan that fits how it is used.",
        buckets: [
          { id: "analytics", label: "Analytics" },
          { id: "basic", label: "Basic" },
          { id: "aux", label: "Auxiliary" },
        ],
        items: [
          { id: "i1", text: "Entra ID sign-ins that four scheduled rules query every five minutes", bucket: "analytics", why: "Rules read it continuously, so it needs the plan built for real-time detection." },
          { id: "i2", text: "Entra audit events read by the rule on new consent grants to AI apps", bucket: "analytics", why: "A scheduled rule depends on them, so they stay where detection runs." },
          { id: "i3", text: "Copilot audit rows read by the rule on use from an unfamiliar country", bucket: "analytics", why: "A detection rule reads them, so they stay where rules run." },
          { id: "i4", text: "Gateway prompt and completion text, opened by the incident response group during cases", bucket: "basic", why: "People search it during incidents, no scheduled rule reads it, and access is limited to the responders." },
          { id: "i5", text: "Web proxy logs searched to scope incidents, with one simple alert on blocked AI domains", bucket: "basic", why: "Medium-touch data used in incident response, with only a simple log alert on it." },
          { id: "i6", text: "Debug logs of the newsroom summarizer, kept in case a developer needs them", bucket: "aux", why: "Verbose and low-touch: nobody watches them and they are rarely opened." },
          { id: "i7", text: "Claude admin-change activity kept for a year for the compliance audit, never queried day to day", bucket: "aux", why: "Audit and compliance data, read rarely and on demand." },
          { id: "i8", text: "Firewall flow records kept for the regulator and read about once a year", bucket: "aux", why: "Low-touch compliance data. The cheapest plan fits." },
          { id: "i9", text: "CloudTrail events that the logging-configuration rule watches", bucket: "analytics", why: "A detection rule reads them continuously, so they stay on Analytics." },
        ],
        fieldNote: "In the Log Analytics workspace, open Tables to see each table's plan. Before moving a table, list the analytics rules that query it.",
      },
      {
        kind: "worksheet",
        title: "The Freshness Board",
        teaches: "Using the age of the newest row and the volume of the last hour to see that a feed has stopped or gone quiet, since a stopped feed raises no alert of its own. It practices the feed health part of the third reading. On the job this board is checked every shift.",
        hints: [
          "Compare each table's newest row with the time the board was read. One is far older than the rest.",
          "A fresh table can still be broken. Compare the last hour's rows with the usual hour, table by table.",
        ],
        primer: {
          title: "Three signs of a sick feed",
          fold: true,
          points: [
            "**Freshness**: how old is the newest row? It catches a feed that stopped, including one no connector reports on.",
            "**Volume**: rows per hour against the usual level. It catches a feed that still trickles but lost most of its data.",
            "**Connector health**: Sentinel's own record of fetch success and failure, for the connectors that report it.",
          ],
          example: {
            label: "Worked example (made-up table)",
            lines: [
              "Board read at 09:00. MailAudit newest row 07:30: ninety minutes with nothing, while it usually writes every minute. Stopped.",
            ],
          },
        },
        prompt: "Thursday 12 November, 16:00 UTC. Ines reads the freshness board for Garrowby's AI tables. Find what has stopped and what has gone quiet.",
        caption: "Freshness board · Thursday 12 November 2026 · read at 16:00 UTC",
        columns: ["Table", "Newest row (UTC)", "Rows in the last hour", "Usual rows per hour"],
        rows: [
          ["ApiManagementGatewayLlmLog", "15:59:48", "41", "880"],
          ["AWSCloudTrail", "15:58:30", "1,912", "1,950"],
          ["ClaudeActivity_CL", "15:56:10", "238", "260"],
          ["CopilotActivity", "15:41:05", "604", "590"],
          ["BedrockInvocation_CL", "14:35:00", "0", "1,430"],
        ],
        questions: [
          { id: "stop", q: "Which table has stopped receiving rows?", hint: "Look for the oldest newest-row time and an empty last hour.", answer: ["BedrockInvocation_CL"], why: "Nothing for well over an hour and no rows in the last hour, while CloudTrail is still arriving at the usual rate. The calls go on; their bodies are no longer recorded." },
          { id: "age", q: "In minutes, how old was its newest row when the board was read?", hint: "The board was read at 16:00 UTC.", answer: ["85"], why: "16:00 minus 14:35 is 85 minutes." },
          { id: "quiet", q: "Which table is fresh but far below its usual volume?", hint: "Its newest row is seconds old.", answer: ["ApiManagementGatewayLlmLog"], why: "41 rows against a usual 880. Something narrowed what the gateway sends, or most apps stopped using it. Freshness alone would call it healthy." },
        ],
        fieldNote: "How Garrowby onboarded the gateway feed, from its change record: 1. question: which app uses which model, at what token cost; 2. diagnostic setting with the generative AI category switched on; 3. sent to the workspace; 4. ApiManagementGatewayLlmLog on Analytics; 5. CorrelationId and subscription keys mapped, join tested on a known request; 6. freshness alert added.",
      },
    ],

    // ── Drill before the graded triage of logging changes ──
    "aisiem-ac1": [
      {
        kind: "queue",
        title: "Three Changes to the Gateway's Logging",
        teaches: "Judging alerts on a logging configuration change by their context: whether the rule matched what it watches, who made the change, whether an approval covers this exact change, and whether logging came back. It practices the logging switch part of the third reading, MITRE ATT&CK T1685.002 Disable or Modify Cloud Log, on the gateway's diagnostic setting.",
        hints: [
          "First check the rule matched what it is meant to watch: the gateway's diagnostic setting. Then ask whether anything is now missing from the record.",
          "A ticket counts only if it covers this resource and this change. Use Verify with IT, and look at whether gateway rows came back.",
        ],
        primer: {
          title: "Four questions for any logging change",
          fold: true,
          points: [
            "Did the rule match what it watches? If it fired on something else, the rule is at fault.",
            "After the change, is anything no longer recorded? Deleting a setting and switching off a category both blind the SOC.",
            "Who made it, from where, and does an approval cover **this** resource and **this** change?",
            "Did logging come back? Authorized work restores what it moved.",
          ],
          example: {
            label: "Worked example (a firewall, not the gateway)",
            lines: [
              "Syslog forwarding pointed to a new collector by the firewall team under an approved change, events flowing again: authorized.",
              "Same change, but the approval was for another firewall and no events arrive: not cleared by the approval.",
            ],
          },
        },
        prompt: "Garrowby's rule \"AI gateway logging configuration changed\" fired three times this week. It watches the AzureActivity table. Open each alert, read the fields, and close or escalate it the way Ines would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "Mon 09:14", severity: "Medium", rule: "AI gateway logging configuration changed", entity: "Azure Policy (managed identity)",
            fields: [
              { k: "OperationNameValue", v: "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE" },
              { k: "Resource", v: "apim-garrowby-ai / diagnosticSettings / ai-gateway-to-sentinel" },
              { k: "Caller", v: "policy-assignment identity of \"Deploy APIM diagnostics to the SOC workspace\"" },
              { k: "Category after the change", v: "Logs related to generative AI gateway: enabled" },
              { k: "Destination after the change", v: "la-garrowby-sec (unchanged)" },
              { k: "ApiManagementGatewayLlmLog rows", v: "no gap in the hour around the change" },
            ],
            context: "Garrowby's platform team assigned this policy so that every gateway keeps sending its logs to the SOC workspace. A remediation task runs after each policy update.",
            verify: { result: "confirmed", message: "Platform team: we updated the policy on Monday morning and its remediation re-wrote the setting with the same values. Recorded in the platform changelog." },
            answer: "btp",
            why: "The rule matched exactly what it watches, a write to the gateway's diagnostic setting. The writer is the company's own policy, the category stays on, the destination is unchanged and no rows went missing. Authorized and harmless: benign true positive. Keep the rule.",
          },
          {
            id: "a2", time: "Wed 11:02", severity: "Medium", rule: "AI gateway logging configuration changed", entity: "stgarrowbyarchive (storage account)",
            fields: [
              { k: "OperationNameValue", v: "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE" },
              { k: "Resource", v: "stgarrowbyarchive / blobServices / diagnosticSettings / blob-audit" },
              { k: "Caller", v: "l.brekke@garrowbymedia.example" },
              { k: "CallerIpAddress", v: "198.51.100.24 (Garrowby office egress)" },
              { k: "ApiManagementGatewayLlmLog rows", v: "no gap" },
            ],
            context: "The rule's query matches any diagnostic setting delete or write in the subscription. It does not filter on the gateway's resource ID.",
            answer: "fp",
            why: "The change was on a storage account, not the AI gateway. The rule fired on something it was never meant to watch, so the rule is at fault: false positive. Scope it to the gateway's resource ID. The storage change itself belongs to whoever watches storage logging.",
          },
          {
            id: "a3", time: "Thu 22:58", severity: "High", rule: "AI gateway logging configuration changed", entity: "o.ilunga@garrowbymedia.example",
            fields: [
              { k: "OperationNameValue", v: "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE" },
              { k: "Resource", v: "apim-garrowby-ai / diagnosticSettings / ai-gateway-to-sentinel" },
              { k: "Category after the change", v: "Logs related to generative AI gateway: disabled" },
              { k: "CallerIpAddress", v: "203.0.113.203 (not a Garrowby range)" },
              { k: "ApiManagementGatewayLlmLog rows since", v: "0" },
              { k: "Gateway requests since (APIM metrics)", v: "2,976" },
            ],
            context: "Ottilie Ilunga is on the platform team. A message in the team channel cites change CHG-3090 for this work.",
            verify: { result: "unverified", message: "Change desk: CHG-3090 covers the Key Vault diagnostic setting and was closed last week. Ottilie Ilunga is on leave and says no change was made tonight." },
            answer: "esc",
            why: "Switching off the category is as blinding as deleting the setting: requests go on and their model and token rows are gone. The ticket covers another resource, the address is outside, the named engineer denies it, and logging never came back. Escalate, have the session revoked and the category restored, and note the gap.",
          },
        ],
        fieldNote: "In Sentinel these changes are in AzureActivity under OperationNameValue MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE or DELETE. Classify the incident as True positive, Benign positive or False positive, and record the reason and any gap in logging.",
      },
    ],
  },
};

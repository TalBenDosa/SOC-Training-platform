import type { RoomExperience } from "./types";

// "Operation Four Links" for the "ai-threat-use-cases" room.
// Script: docs/campaign/121-ai-threat-use-cases.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Vantor Energy and Kasia Lindqvist, as in the readings and graded tasks.
// Signature mechanic: every AI threat becomes a chain of links (what the attacker does, which log shows
// it, which signal separates it from normal use, what the analyst does). The room builds those chains
// (Walk the Four Links), checks which links exist today (the two sorts, the Copilot record), ranks them
// (the inventory worksheet) and then tests them against production (the card duel, the alert queue and
// the streaming trace).
// Game mix: pathway + codebreak + duel, plus sort x2, reader, worksheet, queue and trace.
// Lab data differs from the graded tasks. The pathway walks direct Retrieve calls on FieldDesk's
// knowledge base, never manual poisoning (q1) and never the m1 technique-to-source pairs. The first sort
// uses a tariff archive bucket, a work-order API log, a guardrail delete and public outage maps, not a document
// store with no change history (q1). The defaults sort teaches Retrieve, RetrieveAndGenerate,
// CreateKnowledgeBase, InvokeModelWithResponseStream and S3 GetObject, never InvokeAgent, Converse or
// InvokeModel (q2). The reader is a Copilot record from Word by a customer service lead with three files
// (la1 is a BizChat record by a procurement clerk with two). The worksheet scores five other Vantor
// systems (INV-11 to INV-15) and never asks which ID is built first (f1). The duel teaches card fields
// (validation, blind spots, response, metrics, enrichment, reason), never the label lookup (la1) nor the
// validation-test verdict (q4). The queue's verdicts are an UpdateAgent under a change record, an S3 rule
// misfiring on a service name, and an UpdateDataSource by FieldDesk's own CI role with no pipeline run behind
// it; the graded case is a logging Delete by an unfamiliar IAM user from outside the ranges (ac1). The trace teaches call versus
// completion on Tariff Writer with InvokeModelWithResponseStream and a draft counting rule; the graded
// case is GridAssist on ConverseStream with a threshold alert (ac2).

const FD_ACCOUNT = "270941836512";

export const AI_THREAT_USE_CASES: RoomExperience = {
  roomId: "ai-threat-use-cases",
  codename: "Operation Four Links",
  theme: "fourlinks",
  handler: { name: "Kasia Lindqvist", role: "Detection Engineer, Vantor Energy" },
  briefing: [
    "Vantor Energy keeps the lights on for a region. Its staff use Copilot, its outage team uses GridAssist, its field crews use the FieldDesk agent.",
    "The board wants an AI detection roadmap, and a list of scary threat names is not one.",
    "Every threat has to become a chain: what the adversary does, which log shows it, which signal sets it apart, what the analyst does next.",
    "Kasia Lindqvist needs an analyst who can build those chains and then test them link by link.",
  ],
  mission: "Turn ATLAS techniques into use cases, check which logs exist today, rank the AI systems, write the card and its lifecycle, and judge the first alerts a new use case raises.",
  estimate: "~55 min",
  look: { primary: "#bbf7d0", secondary: "#fcd34d", warn: "#f43f5e" },
  scene: "facilityfourlinks",
  layout: "facility",
  stations: [
    {
      id: "links",
      label: "The Four Links",
      topic: "Threat, observable, data source, logic · MITRE ATLAS · tagging from the entry · the reason line",
      tagline: "From a threat name to a use case",
      building: "office",
      taskIds: ["aiuc-r1", "aiuc-q1", "aiuc-m1"],
    },
    {
      id: "matrix",
      label: "The Coverage Matrix",
      topic: "AI asset inventory · what is logged by default · the Copilot record · label enrichment",
      tagline: "Which links exist today",
      building: "archive",
      taskIds: ["aiuc-r2", "aiuc-q2", "aiuc-la1", "aiuc-q3"],
    },
    {
      id: "backlog",
      label: "The Backlog",
      topic: "Exposure, data reach and agency · the collected-now rule",
      tagline: "What gets built first",
      building: "ticket",
      taskIds: ["aiuc-f1"],
    },
    {
      id: "card",
      label: "The Card and Its Life",
      topic: "The use-case card · the lifecycle · the logging switch · three verdicts",
      tagline: "Write it, prove it, ship it",
      building: "lab",
      taskIds: ["aiuc-r3", "aiuc-o1", "aiuc-ac1"],
    },
    {
      id: "alerts",
      label: "The First Alerts",
      topic: "Streaming calls and completion events · true, benign true and false positives · metrics",
      tagline: "Does the chain hold?",
      building: "control",
      taskIds: ["aiuc-ac2", "aiuc-q4"],
      boss: true,
    },
  ],
  personas: {
    "aiuc-q1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "One roadmap item, half written. Tell me what goes on it." },
    "aiuc-m1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "A technique is only useful when it points at a log. Point each one." },
    "aiuc-q2": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "The platform team has a view on Bedrock coverage. Check it against the reading." },
    "aiuc-la1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "One record. Tell me what it can carry and what it never will." },
    "aiuc-q3": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "An investigator wants an answer from the matrix. Find the cell." },
    "aiuc-f1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "Five rows, one slot this sprint. Apply the rule, then the score." },
    "aiuc-o1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "Same threat, six steps. Put them in the order the card is really made." },
    "aiuc-ac1": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "A card fired in the middle of the night. Work it through and give me your verdict." },
    "aiuc-ac2": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "The overnight count is up and the rule raised an alert. Give me your verdict." },
    "aiuc-q4": { name: "Kasia Lindqvist", role: "Detection Engineer", line: "The first month's numbers are in, and a manager has an opinion on them." },
  },
  briefings: {
    // ── Reading 1: four links, ATLAS, tagging, the reason line ──
    "aiuc-r1": [
      {
        kind: "pathway",
        title: "Walk the Four Links",
        teaches: "Turning one AI threat into a use case by walking its chain: the observable it leaves, the log that records it, the logic that picks it out, and the analyst's first move. It practises the four links of the first reading. On the job this is how a threat on a list becomes a detection someone can run.",
        hints: [
          "Start from what the adversary actually does in this threat: they read, they do not write, and they skip the agent entirely.",
          "At each column ask the next link's question: what trace does it leave, which log records that trace, which fields pick it out, who confirms it. A wrong hop explains why it breaks the chain.",
        ],
        primer: {
          title: "Four links, one chain",
          points: [
            "**Threat**: what the adversary does. **Observable**: the trace it leaves. **Data source**: the log that records the trace. **Logic**: the fields and conditions that pick it out.",
            "Every link must follow from the one before it. A good observable in a log you do not collect, or logic on a field that log does not have, breaks the chain.",
            "Logic that only counts volume misses a careful adversary. Logic that asks **who** against a known list of callers holds up better.",
            "The chain ends with the analyst: whom to ask, and what to check next.",
          ],
          example: {
            label: "Worked example (another threat, another company)",
            lines: [
              "Threat: a leaked deploy key pushes code. Observable: a push by a key that is not the build system's.",
              "Data source: the code host's audit log. Logic: action = push AND actor not in the build allow-list.",
              "Analyst: ask the repository owner, then list every other action by that key.",
            ],
          },
          fold: true,
        },
        prompt: "FieldDesk answers crews from a knowledge base of maintenance manuals. Kasia's threat: someone with an AWS identity calls the knowledge base's Retrieve API directly, skipping the agent, and reads the manuals chunk by chunk. Walk the chain from the threat to the analyst's first move.",
        goal: "the analyst's first move",
        nodes: [
          { id: "threat", label: "The threat", sub: "Direct Retrieve on FieldDesk's knowledge base", x: 10, y: 50 },
          { id: "obsWho", label: "Retrieve by an unlisted identity", sub: "a caller the inventory row does not name", x: 30, y: 22 },
          { id: "obsOrders", label: "A spike in work orders", sub: "FieldDesk opens more tickets", x: 30, y: 50 },
          { id: "obsBill", label: "A jump in GridAssist tokens", sub: "the monthly bill", x: 30, y: 78 },
          { id: "srcMgmt", label: "CloudTrail management events", sub: "the default trail", x: 52, y: 22 },
          { id: "srcData", label: "CloudTrail data events", sub: "selector on AWS::Bedrock::KnowledgeBase", x: 52, y: 50 },
          { id: "srcInvoke", label: "Model invocation logs", sub: "request and response text", x: 52, y: 78 },
          { id: "logicVolume", label: "Retrieve > 500 an hour", sub: "any caller", x: 72, y: 22 },
          { id: "logicWho", label: "Retrieve AND caller not listed", sub: "userIdentity.arn against the inventory", x: 72, y: 50 },
          { id: "logicAgent", label: "InvokeAgent by any caller", sub: "every agent run", x: 72, y: 78 },
          { id: "respAsk", label: "Ask the owner, then scope", sub: "knowledge-base owner, the identity's other calls", x: 90, y: 35 },
          { id: "respDelete", label: "Delete the knowledge base", sub: "stop it at once", x: 90, y: 68 },
        ],
        edges: [
          ["threat", "obsWho"], ["threat", "obsOrders"], ["threat", "obsBill"],
          ["obsWho", "srcMgmt"], ["obsWho", "srcData"], ["obsWho", "srcInvoke"],
          ["obsOrders", "srcMgmt"], ["obsOrders", "srcData"],
          ["obsBill", "srcMgmt"], ["obsBill", "srcInvoke"],
          ["srcMgmt", "logicVolume"], ["srcMgmt", "logicWho"],
          ["srcData", "logicVolume"], ["srcData", "logicWho"], ["srcData", "logicAgent"],
          ["srcInvoke", "logicWho"], ["srcInvoke", "logicAgent"],
          ["logicVolume", "respAsk"], ["logicVolume", "respDelete"],
          ["logicWho", "respAsk"], ["logicWho", "respDelete"],
          ["logicAgent", "respAsk"], ["logicAgent", "respDelete"],
        ],
        route: ["threat", "obsWho", "srcData", "logicWho", "respAsk"],
        notes: {
          threat: "One threat, one behaviour: an identity reads the manuals without going through FieldDesk.",
          obsWho: "The trace is the call itself, made by someone who is not on the list of callers. That is what sets it apart from normal use.",
          srcData: "Retrieve is a data event. It appears in CloudTrail only after an advanced event selector for the knowledge-base resource type is in place.",
          logicWho: "The logic asks who, not how many: eventName Retrieve and a userIdentity.arn that the inventory row does not name. A quiet reader is caught as surely as a loud one.",
          respAsk: "The chain ends with a person and a next step: the owner says whether the identity has a reason, and the identity's other calls show how far it went.",
        },
        traps: {
          obsOrders: "Work orders come from the agent. This threat skips the agent, so it leaves no work orders at all.",
          obsBill: "That is GridAssist's bill, another system. A cost jump says nothing about who read FieldDesk's manuals.",
          srcMgmt: "The default trail holds management events. Retrieve is a data event, so a management-only trail never records it.",
          srcInvoke: "Invocation logs record model calls and what was said to a model. The threat is a retrieval call, and the record that names its caller is the CloudTrail data event.",
          logicVolume: "A volume bar misses the adversary who reads ten manuals and stops. The signal here is the caller, not the count.",
          logicAgent: "InvokeAgent is the normal path: every crew question starts one. This threat never calls it.",
          respDelete: "Deleting first destroys the service crews rely on and the evidence with it. Confirm with the owner, then scope.",
        },
        lesson: "A use case is a chain, and each link has to follow from the one before: the behaviour, its trace, the log that holds the trace, the fields that pick it out, and a person to ask. Break one link and the detection is a guess.",
        fieldNote: "In CloudTrail a Retrieve call carries eventSource bedrock.amazonaws.com, eventName Retrieve and the knowledge base under resources. The selector is set in the trail's data events with resource type AWS::Bedrock::KnowledgeBase.",
      },
      {
        kind: "sort",
        title: "Where Does the Chain Break?",
        teaches: "Finding the link where a roadmap item's chain breaks: nowhere, at the data source (a log that is off or never reaches the SIEM), or at the observable (nothing Vantor could ever see). It practises the opening of the first reading. On the job it tells you whether the next deliverable is a rule, a ticket to a system owner, or a risk decision.",
        hints: [
          "For each item, find the trace first, then ask whether a log Vantor collects today records it.",
          "If something happens entirely outside Vantor's systems, no log of Vantor's can ever hold it. If the log exists but never reaches the SIEM, a rule has nothing to read yet.",
        ],
        primer: {
          title: "Check the links before you write anything",
          points: [
            "Walk each item link by link: the behaviour, the trace it leaves, a log that holds the trace, and whether that log reaches the SIEM today.",
            "A rule can only read a log the SOC actually receives. Where the chain stops tells you what the item needs next.",
            "Some threats happen entirely on someone else's systems and leave nothing in yours.",
          ],
          example: {
            label: "Worked example (a hospital, not Vantor)",
            lines: [
              "Badge cloning at a side door, badge logs reach the SIEM: every link is there, so the card can be written.",
              "Someone photographs the floor plan from the street: no system of the hospital sees it, so it is a decision about prevention.",
            ],
          },
          fold: true,
        },
        prompt: "Kasia's draft roadmap has a pile of AI items. Put each one where it belongs today.",
        buckets: [
          { id: "card", label: "Chain complete" },
          { id: "logreq", label: "Breaks at the data source" },
          { id: "none", label: "Breaks at the observable" },
        ],
        items: [
          { id: "s1", text: "An IAM user's key creates a new Bedrock agent. The default trail is on and collected.", bucket: "card", why: "Creating an agent is a control-plane call, recorded as a management event. Threat, trace, log and fields all exist." },
          { id: "s2", text: "A developer reads the tariff archive bucket object by object. S3 data events are not enabled for that bucket.", bucket: "logreq", why: "The trace is clear (GetObject calls), but object reads are data events and nobody switched them on. Next: a ticket to the bucket owner to enable them." },
          { id: "s3", text: "A competitor trains its own model on Vantor's public outage maps.", bucket: "none", why: "It happens on the competitor's systems. No Vantor log will ever see it, so it is a decision to prevent (what is published) or accept." },
          { id: "s4", text: "FieldDesk's role creates work orders through a tool. The work-order system keeps an API log, but it is not forwarded to the SIEM.", bucket: "logreq", why: "The log exists, it just does not reach the analysts. The first deliverable is forwarding, then the card." },
          { id: "s5", text: "A role session deletes a Bedrock guardrail with DeleteGuardrail. The default trail is on and collected.", bucket: "card", why: "Removing a guardrail is a configuration change, a management event in a trail Vantor already reads." },
          { id: "s6", text: "A researcher publishes a jailbreak for the model family GridAssist uses.", bucket: "none", why: "The publication happens outside Vantor. There is nothing to detect in Vantor's logs; the response is prevention, such as testing guardrails against it." },
          { id: "s7", text: "A staff member's Copilot session is used from a stolen laptop. CopilotInteraction records are collected.", bucket: "card", why: "The interaction is recorded automatically and collected. The logic can compare the session's ClientIP with the addresses the user normally works from." },
        ],
        fieldNote: "On a real roadmap the ticket for a missing source names the log, the destination and the use case it would unlock, and detection engineers track those tickets beside the cards, because they are the work that unblocks them.",
      },
      {
        kind: "codebreak",
        title: "Words on the Card",
        teaches: "The vocabulary every Vantor card uses: the name of the second link, the ID prefix of ATLAS techniques, the two NIST AI RMF functions a card cites, and the ATT&CK technique for hijacked resources. It practises the ATLAS, tagging and reason-line parts of the first reading.",
        hints: [
          "Each clue points at one section of the first reading: the four links, the ATLAS table, the warning about tagging from a name, or the reason line.",
          "Letter feedback helps: lock in the letters that turn green and move the others. Technique IDs are one letter and four digits.",
        ],
        primer: {
          title: "Where the words come from",
          points: [
            "The four links: threat, the trace it leaves, the log that records it, the logic.",
            "MITRE ATLAS lists adversary techniques against AI systems. Each ID starts with the same three letters, then T and four digits.",
            "Read the entry, not the name: cost harvesting means harm to the victim's budget; using a victim's cloud for your own work is resource hijacking, an ATT&CK technique.",
            "The NIST AI RMF has four functions. One holds the inventory of AI systems, another holds monitoring after deployment.",
          ],
          example: {
            label: "Worked example (another framework)",
            lines: [
              "Clue: the ATT&CK tactic ID for Stealth. Code: TA0005.",
              "Clue: the port HTTPS listens on. Code: 443.",
            ],
          },
          fold: true,
        },
        prompt: "Kasia's cards use the same handful of words. Break each code from its clue; wrong letters tell you how close you are.",
        rounds: [
          { id: "c1", clue: "The second link of every use case: the trace an adversary's action leaves behind.", answer: "OBSERVABLE", why: "Threat, observable, data source, logic. Without an observable a threat cannot be detected, only prevented or accepted." },
          { id: "c2", clue: "The three letters every MITRE ATLAS technique ID begins with.", answer: "AML", why: "ATLAS IDs read AML.T followed by four digits, for example AML.T0024. They name techniques against AI systems." },
          { id: "c3", clue: "The NIST AI RMF function whose subcategory 4.1 says post-deployment monitoring plans are implemented.", answer: "MANAGE", why: "Monitoring a deployed AI system sits under MANAGE. A detection card for a running system cites it as its reason." },
          { id: "c4", clue: "The NIST AI RMF function whose subcategory 1.6 asks for mechanisms to inventory AI systems.", answer: "GOVERN", why: "The inventory is governance work. A card that depends on the inventory row can cite it." },
          { id: "c5", clue: "The ATT&CK technique for resource hijacking: an adversary runs their own workloads on a victim's resources. Letter and four digits.", answer: "T1496", why: "Resource hijacking is T1496, with T1496.004 Cloud Service Hijacking for cloud services. It is not cost harvesting, whose aim is the victim's financial harm." },
        ],
        lesson: "A card speaks a fixed language: the four links, an ATLAS ID read from its entry, an ATT&CK ID where one fits, and a reason line that names the NIST AI RMF function it serves.",
        fieldNote: "In a detection repository these words become fields: tags such as atlas.AML.T0012 and attack.t1496.004 on the rule, and a reason or justification line that auditors read during a review.",
      },
    ],

    // ── Reading 2: inventory, defaults, the matrix, the Copilot record ──
    "aiuc-r2": [
      {
        kind: "sort",
        title: "Logged Today, or Switched On First?",
        teaches: "Knowing which AI records exist with default settings and which have to be switched on: management events, data events behind an advanced selector, model invocation logging, and the Copilot audit record. It practises the defaults section of the second reading. On the job it is how a coverage matrix gets filled honestly.",
        hints: [
          "For CloudTrail ask whether the operation changes configuration or uses a resource. The reading names three Bedrock operations that are data events.",
          "For the words sent to a model, think about which Bedrock feature stores content and how it ships. The Copilot record is written without anyone switching it on.",
        ],
        primer: {
          title: "Three switches to know",
          points: [
            "CloudTrail **management events** are logged by default. Most Bedrock calls, including streaming model calls, are recorded there.",
            "CloudTrail **data events** are not logged until an **advanced event selector** is set for the resource type, such as AWS::Bedrock::KnowledgeBase or AWS::S3::Object.",
            "The Microsoft 365 **CopilotInteraction** record is generated automatically.",
          ],
          example: {
            label: "Worked example (other services)",
            lines: [
              "`lambda:CreateFunction`: management event, in the default trail.",
              "`dynamodb:Query` on a table: data event, needs a selector.",
            ],
          },
          fold: true,
        },
        prompt: "Kasia is filling the coverage matrix. For each record, decide whether Vantor has it today with default settings, or whether someone must switch it on first.",
        buckets: [
          { id: "default", label: "Logged by default" },
          { id: "switch", label: "Switch on first" },
        ],
        items: [
          { id: "d1", text: "CreateKnowledgeBase in CloudTrail", bucket: "default", why: "Creating a knowledge base is control-plane work, a management event." },
          { id: "d2", text: "Retrieve on FieldDesk's knowledge base, in CloudTrail", bucket: "switch", why: "Retrieve is a data event. It needs an advanced event selector for AWS::Bedrock::KnowledgeBase." },
          { id: "d3", text: "RetrieveAndGenerate in CloudTrail", bucket: "switch", why: "Also a data event, so it is absent until a selector is configured." },
          { id: "d4", text: "The prompt text of a Tariff Writer model call", bucket: "switch", why: "Only Bedrock model invocation logging stores request and response text, and it starts disabled. CloudTrail names the caller and the model, never the words." },
          { id: "d5", text: "A CopilotInteraction audit record", bucket: "default", why: "Microsoft 365 writes it automatically for each Copilot interaction." },
          { id: "d6", text: "InvokeModelWithResponseStream in CloudTrail", bucket: "default", why: "Bedrock logs streaming model calls as management events." },
          { id: "d7", text: "PutModelInvocationLoggingConfiguration in CloudTrail", bucket: "default", why: "Changing the logging configuration is a management event, so the switch itself is always on record." },
          { id: "d8", text: "GetObject on the tariff archive bucket, in CloudTrail", bucket: "switch", why: "S3 object reads are data events." },
        ],
        fieldNote: "In the CloudTrail console, data events appear under the trail's Data events section with one selector per resource type. Invocation logging lives in the Bedrock console under Settings, with an S3 or CloudWatch Logs destination.",
      },
      {
        kind: "reader",
        title: "Read a Copilot Record",
        teaches: "Reading a Microsoft 365 CopilotInteraction record field by field: the user, the host app, the messages, the files Copilot used and the label on each. It practises the Copilot part of the second reading on another user. On the job it decides which Copilot use cases a SOC can build on this source.",
        hints: [
          "Everything Copilot-specific sits inside CopilotEventData. Read its keys one at a time.",
          "AccessedResources has one entry per file. Only some entries carry a label identifier, so read each entry to the end.",
        ],
        primer: {
          title: "What a CopilotInteraction record lists",
          points: [
            "`UserId`: who used Copilot. `AppHost`: the Microsoft 365 app it ran in, such as Word, Teams or BizChat.",
            "`AccessedResources`: one entry per file Copilot used, with its name, site and, if the file is labelled, a `SensitivityLabelId`.",
            "Read the schema for what it lists and for what it does not.",
          ],
          example: {
            label: "Worked example (a Teams meeting)",
            lines: [
              "`\"AppHost\": \"Teams\"`: Copilot ran in Teams.",
              "`{ \"Name\": \"Budget.xlsx\", \"SensitivityLabelId\": \"…\" }`: Copilot read a labelled file.",
            ],
          },
          fold: true,
        },
        prompt: "Sanne Kok, who leads customer service, used Copilot while drafting a letter to customers after an outage. Kasia pulls the record. Answer each objective from the record itself.",
        source: "Microsoft 365 unified audit log · CopilotInteraction · 16 Oct 2026 (UTC)",
        header: ["{"],
        lines: [
          '  "CreationTime": "2026-10-16T13:05:52",',
          '  "Id": "4e7b2d90-6c3a-4f15-8b21-9d0e5a7c3f68",',
          '  "Operation": "CopilotInteraction",',
          '  "RecordType": 261,',
          '  "Workload": "Copilot",',
          '  "UserId": "s.kok@vantor-energy.example",',
          '  "ClientIP": "10.22.18.40",',
          '  "CopilotEventData": {',
          '    "AppHost": "Word",',
          '    "Contexts": [ { "Id": "https://sharepoint.vantor-energy.example/sites/CustomerService/Shared%20Documents/Outage-Letter-Draft.docx", "Type": "docx" } ],',
          '    "Messages": [ { "Id": "1760619950117", "isPrompt": true }, { "Id": "1760619952480", "isPrompt": false } ],',
          '    "AccessedResources": [',
          '      { "Action": "Read", "Name": "Outage-Letter-Draft.docx", "Type": "docx", "SiteUrl": "https://sharepoint.vantor-energy.example/sites/CustomerService/Shared%20Documents/Outage-Letter-Draft.docx" },',
          '      { "Action": "Read", "Name": "Compensation-Rules-2026.pdf", "Type": "pdf", "SensitivityLabelId": "9b2e7c14-5a3f-4d81-b6e0-1c8f4a2d7e93", "SiteUrl": "https://sharepoint.vantor-energy.example/sites/CustomerService/Shared%20Documents/Compensation-Rules-2026.pdf" },',
          '      { "Action": "Read", "Name": "Complaints-Q3-Summary.xlsx", "Type": "xlsx", "SiteUrl": "https://sharepoint.vantor-energy.example/sites/CustomerService/Shared%20Documents/Complaints-Q3-Summary.xlsx" }',
          "    ]",
          "  }",
          "}",
        ],
        notes: {
          0: "CreationTime: when the interaction was recorded, in UTC.",
          2: "Operation: CopilotInteraction. RecordType 261 is the same thing as a number.",
          6: "ClientIP: an internal address, as expected for an office user.",
          9: "Contexts: the document open in Word at the time.",
          10: "Messages: one Id and an isPrompt flag per message.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [8], task: "Tap the line that names the Microsoft 365 app Copilot ran in.", hint: "It sits inside CopilotEventData.", why: "AppHost: Word. A use case can scope on it, for example Copilot use in Teams meetings only." },
          { id: "o2", type: "count", answer: 3, match: '"Action": "Read"', task: "How many files did Copilot read for this answer?", hint: "Count the entries under AccessedResources.", why: "Three entries, each with Action Read. A use case about what Copilot reached for a user counts and lists these." },
          { id: "o3", type: "line", answer: [13], task: "Tap the file that carries a sensitivity label.", hint: "Look for an entry with one field more than the others.", why: "Only the PDF has a SensitivityLabelId. Unlabelled files simply have no such field." },
          { id: "o4", type: "line", answer: [5], task: "Tap the line that names the person whose session this was.", hint: "An address in Vantor's mail domain, outside CopilotEventData.", why: "UserId names the user. Every Copilot use case starts from who." },
        ],
        lesson: "A CopilotInteraction record tells you who, in which app, and which files Copilot reached. Before you build a use case on it, check each property against what the use case needs to read.",
        fieldNote: "In Microsoft Purview Audit search on the CopilotInteraction activity; in Microsoft Sentinel the records arrive in the CopilotActivity table, with AccessedResources inside the event data.",
      },
    ],

    // ── Drill before the graded backlog flag ──
    "aiuc-f1": [
      {
        kind: "worksheet",
        title: "Score Five Inventory Rows",
        teaches: "Scoring AI inventory rows on exposure, data reach and agency, and applying the collected-now rule before the score. It practises the ranking part of the second reading on five other Vantor systems. On the job this decides which detection the team builds this sprint.",
        hints: [
          "The score is the three numbers added together. Work it out for every row before comparing.",
          "Then read the last column. A row whose data source is not collected cannot get a rule yet, whatever it scores.",
        ],
        primer: {
          title: "Vantor's ranking convention",
          points: [
            "**Exposure**: 1 named internal users, 2 all staff or partners, 3 the public.",
            "**Data reach**: 1 public, 2 internal, 3 regulated or secret.",
            "**Agency**: 1 answers only, 2 reads internal sources, 3 calls tools that change something.",
          ],
          example: {
            label: "Worked example (two made-up rows)",
            lines: [
              "Row X: 3 + 2 + 2 = 7, source not collected. Row Y: 2 + 2 + 1 = 5, source collected.",
            ],
          },
          fold: true,
        },
        prompt: "Kasia drafts the inventory rows for five systems that are not yet on the backlog. Score them and apply the rule.",
        caption: "Vantor Energy · AI asset inventory draft · systems outside the current backlog · SOC wall note: no rule on a source we do not collect",
        columns: ["id", "system", "exposure", "data reach", "agency", "data source", "collected today"],
        rows: [
          ["INV-11", "Tariff Writer (drafts tariff notices)", "1", "2", "1", "CloudTrail management events", "yes"],
          ["INV-12", "Crew Planner agent (books crews and vans)", "1", "2", "3", "Scheduling API audit log", "no"],
          ["INV-13", "Billing Helper (public chat on the bill)", "3", "3", "2", "Model invocation logs", "no"],
          ["INV-14", "Meter Read Classifier", "1", "3", "1", "CloudTrail management events", "yes"],
          ["INV-15", "Supplier Q&A bot (partners)", "2", "2", "2", "App gateway request log", "yes"],
        ],
        questions: [
          { id: "w1", q: "What does Billing Helper score?", hint: "Exposure plus data reach plus agency.", answer: ["8"], why: "3 + 3 + 2 = 8: public, regulated billing data, and it reads internal sources." },
          { id: "w2", q: "Which row scores highest? Give its id.", hint: "Add up each row, then compare.", answer: ["INV-13", "inv-13", "INV13"], why: "INV-13 at 8 is ahead of the rest. The score says it matters most." },
          { id: "w3", q: "Can the top-scoring row get a rule this sprint? yes or no", hint: "Read the last two columns of that row, then the wall note.", answer: ["no"], why: "Its source is not collected, so a rule would have nothing to read. Billing Helper waits for its invocation logs." },
          { id: "w4", q: "Among the rows whose source is collected today, what is the highest score?", hint: "Skip every row marked no, then compare the rest.", answer: ["6"], why: "INV-15 scores 2 + 2 + 2 = 6, ahead of INV-14 at 5 and INV-11 at 4." },
        ],
        fieldNote: "Real inventories keep these columns in a CMDB or a GRC tool. Detection engineers re-score them when a system changes exposure or gains a tool, since an agent that starts writing data moves straight up the list.",
      },
    ],

    // ── Reading 3: the card, the lifecycle, the logging switch, three verdicts ──
    "aiuc-r3": [
      {
        kind: "duel",
        title: "Hold the Card",
        teaches: "What each field of a use-case card is for, by meeting the problem it answers: validation, blind spots, response, metrics, enrichment and the reason line. It practises the card section of the third reading. On the job these fields decide whether a detection survives its first months in production.",
        hints: [
          "Read each move as a question someone will ask about the card, then find the field written to answer exactly that question.",
          "Some cards in the hand answer none of these problems. Match the problem to the field whose whole purpose is that question.",
        ],
        primer: {
          title: "The fields of a Vantor card",
          points: [
            "Objective, threat, reason, data sources, logic, enrichment, tuning, blind spots, validation, response, metrics.",
            "The layout borrows from Palantir's **ADS** (Alerting and Detection Strategy) framework: goal, categorization, blind spots and assumptions, false positives, validation, priority, response.",
            "**Validation** means making the rule fire once on purpose. **Metrics** means alerts per week, share confirmed, share false positive, days since the last successful validation.",
          ],
          example: {
            label: "Worked example (a mail rule)",
            lines: [
              "Problem: the mail rule ignores messages relayed through a partner gateway.",
              "Field: Blind spots. Write it down, so nobody assumes the rule sees that path.",
              "That mail card's history, as filed: threat entry read · inventory row found · coverage checked · logic written · validated on purpose · deployed · metrics reviewed.",
            ],
          },
          fold: true,
        },
        prompt: "A new card meets production. Each round a problem lands; play the card field that answers it. Played cards are gone.",
        attacker: "Production",
        moves: [
          { id: "m1", move: "Silent since launch", detail: "AIUC-09 went live in March and has never fired. Nobody can say whether it is able to.", counter: "validation", hint: "Which field proves the rule can fire?", why: "Validation generates a representative true positive on purpose. Until it fires once, nobody knows whether the rule works or is broken." },
          { id: "m2", move: "The account nobody watches", detail: "FieldDesk's test environment runs in a second AWS account that Vantor's trail does not cover.", counter: "blindspots", hint: "Which field tells the next analyst what the rule cannot see?", why: "Blind spots record what the rule cannot see, so nobody reads silence from that account as safety, and the gap goes to the coverage matrix." },
          { id: "m3", move: "The night call", detail: "At 03:00 the alert reaches an analyst who has never heard of the system it names.", counter: "response", hint: "Which field says whom to call and what to do first?", why: "Response names the owner from the inventory row and the first steps, so the night analyst acts instead of guessing." },
          { id: "m4", move: "Is it worth it?", detail: "The CISO asks whether this card earns the analyst hours it costs.", counter: "metrics", hint: "Which field holds the numbers?", why: "Metrics answer it: alerts per week, the share confirmed, the share closed as false positive, days since the last successful validation." },
          { id: "m5", move: "A number, not a name", detail: "An alert shows only an account number and a role ID. The analyst cannot tell which application it belongs to.", counter: "enrichment", hint: "Which field turns raw identifiers into something a person can judge?", why: "Enrichment adds what the record lacks. Here the account and role are joined to the system and owner in the inventory row." },
          { id: "m6", move: "Why does this exist?", detail: "An auditor asks which risk this card answers and under which framework.", counter: "reason", hint: "Which field ties the card to a framework?", why: "The reason line cites the risk and the framework, such as MANAGE 4.1 of the NIST AI RMF for monitoring a deployed system." },
        ],
        cards: [
          { id: "validation", name: "Validation", effect: "Fire the rule once on purpose with a representative test." },
          { id: "blindspots", name: "Blind spots", effect: "Write down what the rule cannot see." },
          { id: "response", name: "Response", effect: "Owner from the inventory row and the first steps." },
          { id: "metrics", name: "Metrics", effect: "Alerts per week, share confirmed, share false positive, days since validation." },
          { id: "enrichment", name: "Enrichment", effect: "Add context the raw record lacks, such as owner and system." },
          { id: "reason", name: "Reason", effect: "The risk and framework line the card serves." },
          { id: "rename", name: "Rename the card", effect: "Give it a clearer title in the SIEM." },
          { id: "colour", name: "Change the severity colour", effect: "Show the alert in another colour." },
          { id: "copy", name: "Copy a vendor rule", effect: "Replace the logic with a stock rule as it ships." },
        ],
        lesson: "Every field on a card answers a question production will ask. Validation proves the rule can fire, blind spots say where it cannot see, response and enrichment make the alert usable at 03:00, metrics and the reason line justify its cost.",
        fieldNote: "In a detection-as-code repository these fields sit in the rule's metadata file next to the query. Teams schedule validation as a recurring test, and the metrics come from the SIEM's incident classifications.",
      },
    ],

    // ── Drill before the graded verdict on a deleted logging configuration ──
    "aiuc-ac1": [
      {
        kind: "queue",
        title: "Three Cards, Three Verdicts",
        teaches: "Giving a new use case's alerts the right verdict: a true positive to escalate, a benign true positive that is authorised, and a false positive where the logic misfired. It practises the verdicts and the logging switch in the third reading, on three other cards. On the job the verdict decides whether the card is tuned, kept, or someone is woken up.",
        hints: [
          "First check whether the rule fired on the behaviour it was written for. Compare the field it tests with what that field actually holds.",
          "If the behaviour is real, authorisation decides: read the context for a change record and use Verify with IT to reach the owner named in the inventory.",
        ],
        primer: {
          title: "Three verdicts and how to reach them",
          points: [
            "Question one: did the rule match the behaviour it was built for, or something else that only looks like it?",
            "Question two: if the behaviour is real, did anyone with the right to approve it do so?",
            "Escalate when it is real and unapproved. Close as benign when it is real and approved. Close as false when the logic matched the wrong thing, and fix the logic.",
          ],
          example: {
            label: "Worked example (a firewall card)",
            lines: [
              "Card: admin rule added to the edge firewall. Fires during CHG-1180, owner confirms: benign true positive.",
              "Fires on a read-only config export that the parser tagged as a change: false positive, the parser mapping is fixed.",
            ],
          },
          fold: true,
        },
        prompt: "Three of Vantor's newer cards fired this week. Open each alert, read the fields, and close or escalate it.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, fix the logic", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "10:20", severity: "Medium", rule: "AIUC-11 FieldDesk agent changed", entity: "platform-deploy (role)",
            fields: [
              { k: "eventSource", v: "bedrock.amazonaws.com" },
              { k: "eventName", v: "UpdateAgent" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${FD_ACCOUNT}:assumed-role/platform-deploy/p.vos` },
              { k: "sourceIPAddress", v: "192.0.2.17 (Vantor egress)" },
              { k: "requestParameters.agentName", v: "fielddesk-crews" },
            ],
            context: "Change calendar: CHG-6043, FieldDesk instruction update, today 10:00 to 11:00. FieldDesk's inventory row names Femke Aalders as owner.",
            verify: { result: "confirmed", message: "Femke Aalders: the instruction update is ours. Pieter Vos deployed it under CHG-6043 as planned." },
            answer: "btp",
            why: "The rule caught exactly what it watches, an agent change, and the change is authorised by a calendar entry and its owner. Benign true positive: close it with the change reference on the incident.",
          },
          {
            id: "a2", time: "13:41", severity: "Low", rule: "AIUC-12 Manuals bucket read from outside the known egress", entity: "kb-fielddesk-sync (role)",
            fields: [
              { k: "eventSource", v: "s3.amazonaws.com" },
              { k: "eventName", v: "GetObject" },
              { k: "requestParameters.bucketName", v: "vantor-fielddesk-manuals" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${FD_ACCOUNT}:assumed-role/kb-fielddesk-sync/BedrockKnowledgeBaseSession` },
              { k: "userIdentity.invokedBy", v: "bedrock.amazonaws.com" },
              { k: "sourceIPAddress", v: "bedrock.amazonaws.com" },
            ],
            context: "The rule fires when sourceIPAddress is not in 192.0.2.0/24. The knowledge base's scheduled sync started at 13:40 and reads the bucket with its own service role.",
            answer: "fp",
            why: "When an AWS service acts for you, CloudTrail writes the service's name in sourceIPAddress, not an address. The rule compared a name with an address range and misfired on the knowledge base's own sync. False positive: exclude events with invokedBy set, or test that the field is an IP.",
          },
          {
            id: "a3", time: "23:52", severity: "High", rule: "AIUC-14 Knowledge-base data source changed", entity: "fielddesk-ci (role)",
            fields: [
              { k: "eventSource", v: "bedrock.amazonaws.com" },
              { k: "eventName", v: "UpdateDataSource" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${FD_ACCOUNT}:assumed-role/fielddesk-ci/pipeline-run` },
              { k: "sourceIPAddress", v: "192.0.2.31 (Vantor egress)" },
              { k: "requestParameters.knowledgeBaseId", v: "FDKBMANUALS" },
              { k: "requestParameters.dataSourceConfiguration.s3Configuration.bucketArn", v: "arn:aws:s3:::manuals-mirror-0921" },
              { k: "Bucket owner", v: "account 444455556666 (not a Vantor account)" },
            ],
            context: "fielddesk-ci is FieldDesk's deployment role, and it does change the knowledge base during releases. The pipeline history shows no run after 18:00, and the calendar has no release tonight.",
            verify: { result: "unverified", message: "Femke Aalders: no release tonight, and the manuals have never come from a bucket outside our accounts." },
            answer: "esc",
            why: "A familiar role and a familiar address, yet no pipeline run produced the call and the owner denies it. From now on FieldDesk would answer crews from manuals in a stranger's bucket. True positive: escalate, put the data source back, and find who used the role's credentials.",
          },
        ],
        fieldNote: "In Sentinel the verdict is the incident's Classification: True positive, Benign positive (the portal's name for a benign true positive) or False positive. Those classifications feed each card's metrics.",
      },
    ],

    // ── Drill before the boss verdict: call versus completion ──
    "aiuc-ac2": [
      {
        kind: "trace",
        title: "Call or Completion?",
        teaches: "Telling a streaming model call from its stream-completion event in CloudTrail, linking them by parentRequestId, and choosing the one condition that counts invocations. It practises the streaming detail of the third reading on another application. On the job it keeps every volume card honest when a team switches to streaming.",
        hints: [
          "Both records of one streaming call share eventName, identity and address. Read the column that names the kind of record.",
          "The completion event points back to its call through parentRequestId. Match it to the call's requestID character for character, not by position.",
        ],
        primer: {
          title: "One streaming call, two records",
          points: [
            "Streaming operations such as InvokeModelWithResponseStream write the **API call** (eventType `AwsApiCall`) and, when the stream ends, a **stream-completion event** (eventType `AwsServiceEvent`).",
            "The completion event carries the token counts. Its `serviceEventDetails.parentRequestId` holds the `requestID` of its call.",
          ],
          example: {
            label: "Worked example (made-up IDs)",
            lines: [
              "AwsApiCall, requestID r-7 · AwsServiceEvent, parentRequestId r-7",
              "Two records, one call. The tokens are on the second.",
            ],
          },
          fold: true,
        },
        prompt: "Tariff Writer, the tool that drafts tariff notices, streams its answers. Kasia wants one request traced end to end and a counting condition Kasia can trust. Click the row that answers each step.",
        lead: "Tariff Writer (role app-tariffwriter-prod), one request at about 10:14:20 UTC on 30 October",
        steps: [
          {
            id: "s1",
            ask: "Find the invocation itself: Tariff Writer's call at about 10:14:20.",
            source: "CloudTrail · eventName InvokeModelWithResponseStream",
            columns: ["eventTime", "eventType", "userIdentity.arn", "requestID", "parentRequestId"],
            rows: [
              ["10:14:02", "AwsApiCall", "role/app-tariffwriter-prod", "3d8f0c52-6a1e-4b97-8e24-c5f17a0b9d61", "-"],
              ["10:14:09", "AwsServiceEvent", "role/app-tariffwriter-prod", "-", "3d8f0c52-6a1e-4b97-8e24-c5f17a0b9d61"],
              ["10:14:21", "AwsApiCall", "role/app-tariffwriter-prod", "9e41b7d0-2c5a-4f83-a6d9-0b3e8c72f514", "-"],
              ["10:14:22", "AwsApiCall", "role/app-meterread-prod", "f0a6c3e9-7d12-4b58-9c40-e2b5d8a1f367", "-"],
              ["10:14:27", "AwsServiceEvent", "role/app-meterread-prod", "-", "f0a6c3e9-7d12-4b58-9c40-e2b5d8a1f367"],
              ["10:14:33", "AwsServiceEvent", "role/app-tariffwriter-prod", "-", "9e41b7d0-2c5a-4f83-a6d9-0b3e8c72f514"],
            ],
            answer: 2,
            why: "AwsApiCall by Tariff Writer's role at 10:14:21. The row at 10:14:22 is a call by another application, and the AwsServiceEvent rows are completions, not calls.",
            learned: "Call 9e41b7d0… at 10:14:21",
          },
          {
            id: "s2",
            ask: "Which completion event carries that call's token counts?",
            source: "CloudTrail · stream-completion events",
            columns: ["eventTime", "eventType", "parentRequestId", "inputTokens", "outputTokens"],
            rows: [
              ["10:14:09", "AwsServiceEvent", "3d8f0c52-6a1e-4b97-8e24-c5f17a0b9d61", "1880", "402"],
              ["10:14:27", "AwsServiceEvent", "f0a6c3e9-7d12-4b58-9c40-e2b5d8a1f367", "3105", "644"],
              ["10:14:33", "AwsServiceEvent", "9e41b7d0-2c5a-4f83-a6d9-0b3e8c72f514", "2412", "530"],
            ],
            answer: 2,
            why: "parentRequestId equals the call's requestID exactly. The completion right after the call belongs to the meter-read application, so position proves nothing.",
            learned: "2,412 tokens in, 530 out",
          },
          {
            id: "s3",
            ask: "Kasia drafts a counting rule for Tariff Writer. Which condition counts one record per invocation in this minute?",
            source: "Draft conditions, tested on app-tariffwriter-prod, 10:14:00 to 10:14:59",
            columns: ["Condition", "Records counted"],
            rows: [
              ['eventName = "InvokeModelWithResponseStream"', "4"],
              ['eventType = "AwsApiCall"', "2"],
              ['userAgent contains "Boto3"', "4"],
              ['readOnly = true', "4"],
            ],
            answer: 1,
            why: "Tariff Writer made two calls in the minute. The other conditions are true of the call and of its completion alike, so they count each call twice.",
            learned: "Count with eventType = AwsApiCall",
          },
        ],
        fieldNote: "In a SIEM, token totals come from the AwsServiceEvent rows joined to their calls on serviceEventDetails.parentRequestId. Check every volume card when an application team announces a switch to streaming.",
      },
    ],
  },
};

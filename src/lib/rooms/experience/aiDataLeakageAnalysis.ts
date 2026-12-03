import type { RoomExperience } from "./types";

// "Operation Copy Shop" for the "ai-data-leakage-analysis" room.
// Script: docs/campaign/120-ai-data-leakage-analysis.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Tessaly Pharma, as in the readings and graded tasks. The readings name no lead,
// so the handler is Marit Kovalenko, SOC shift lead at Tessaly (name unused elsewhere).
// Signature: sensitive data leaving through an AI tool. The labs make the learner tell which pastes,
// uploads and outputs carried regulated or confidential data out, which control caught them and which
// slipped through: the four leak paths, the guards on the route out, the gateway at the exit, and the
// count of what really left.
// Game mix: intercept + pathway + rush, plus sort x2, reader x2, queue and worksheet (field work).
// Lab data differs from the graded tasks. The four-paths sort never uses a Copilot summary that shows
// trial results to a statistician (q1). The audit record lab is a finance clerk's IBAN paste with
// EnforcementMode 4 on 12 November; the graded record is a subject ID paste with mode 3 (la1), and the
// lab never asks where the destination is. The queue's three alerts are a compound synthesis route to an
// AI translation site, a Copilot listing under an approved plan, freezer asset tags, and an advisers' fee file uploaded to an AI slide maker with the
// built-in workflow reason, refuted by the owner; the graded case
// is a subject workbook upload to chatgpt.com (ac1). The route-out pathway follows an onboarded laptop in
// Chrome with TLS inspection on; the graded question is an un-onboarded contractor laptop with no
// decryption (q2), which no lab shows. The gateway lab reads a Regulatory Affairs upload to
// aiscribe.example on 19 November and asks method, site, inspection, action and whose session it was, never the bytes or the
// AI-site account (la2 asks those on M. Osei's chatgpt.com rows; requestsize appears only as a labelled note). The live or
// sample sort reads signs in the content only (copied site numbers, a 1970 date of birth, PLACEHOLDER
// doses); it has no file names, no test card numbers, no placeholder names and no owner statement (ac2).
// The worksheet is a web gateway export (not Activity explorer) of employee IDs sent to
// quillpad.example on 24 November; its decoys are a GET page read, another user's row, a SharePoint
// upload and a Blocked request, and the learner dedupes a file against an earlier request; the graded
// flag counts trial subject IDs to chatgpt.com from Activity explorer rows (f1). The recall rush rotates or not rotates leaked items; it never judges a deleted
// conversation (q3). The worksheet primer shows a closed six-line worksheet from another company as data; no lab asks the
// order (o1) or the source-to-question matching (m1). Primers give definitions and data, not the graded
// rules in graded wording.

export const AI_DATA_LEAKAGE_ANALYSIS: RoomExperience = {
  roomId: "ai-data-leakage-analysis",
  codename: "Operation Copy Shop",
  theme: "copyshop",
  handler: { name: "Marit Kovalenko", role: "SOC Shift Lead, Tessaly Pharma" },
  briefing: [
    "Tessaly Pharma. A research team is days from a submission deadline, and AI sites promise to make the work go faster.",
    "An AI site is a public copy shop: the job comes back at once, and nobody can check what the machine kept.",
    "Tonight the DLP alerts start to stack up: a paste, an upload, card numbers at a site with no contract.",
    "Marit Kovalenko needs an analyst who can say what really left, what was caught and what slipped through.",
  ],
  mission: "Name the leak path, read a DLP match and its enforcement mode, follow an upload past every guard on the way out, tell live data from sample data, and count what really reached an outside AI account.",
  estimate: "~50 min",
  look: { primary: "#f9a8d4", secondary: "#93c5fd", warn: "#f97316" },
  scene: "facilitycopyshop",
  layout: "facility",
  stations: [
    {
      id: "paste",
      label: "The Paste",
      topic: "The four leak paths · the audit record · enforcement modes · Count and UniqueCount",
      tagline: "What the desk saw",
      building: "archive",
      taskIds: ["ailk-r1", "ailk-q1", "ailk-la1"],
    },
    {
      id: "upload",
      label: "The Upload",
      topic: "The Activity explorer row · Justification · true positive, benign true positive, false positive",
      tagline: "Warned, and went on anyway?",
      building: "emergency",
      taskIds: ["ailk-ac1"],
    },
    {
      id: "guards",
      label: "Three Guards",
      topic: "Endpoint, browser and network DLP · the gateway row · decryption · requestsize and responsesize",
      tagline: "Who stands on the way out",
      building: "factory",
      taskIds: ["ailk-r2", "ailk-q2", "ailk-la2"],
    },
    {
      id: "testdata",
      label: "Test Data",
      topic: "False positives on sample data · the data owner · which source answers which question",
      tagline: "Numbers that belong to nobody",
      building: "lab",
      taskIds: ["ailk-ac2", "ailk-m1"],
    },
    {
      id: "scope",
      label: "Line Four",
      topic: "The scoping worksheet · the account problem · recall and rotation · notification inputs",
      tagline: "How much really left",
      building: "control",
      taskIds: ["ailk-r3", "ailk-q3", "ailk-o1", "ailk-f1"],
      boss: true,
    },
  ],
  personas: {
    "ailk-q1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "Before you pull any logs, tell me which way out this was." },
    "ailk-la1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "The first alert of the night. Read the record before you decide anything." },
    "ailk-ac1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "Same user, same evening, another row. Work it through and give me your call." },
    "ailk-q2": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "A contractor laptop, a gateway row, an empty field. What does it really tell us?" },
    "ailk-la2": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "Morning shift, new alert, other team. Read the row before the title." },
    "ailk-ac2": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "The findings are in from the people who own the files. Your verdict." },
    "ailk-m1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "Five sources on the case board. Put each one where it belongs." },
    "ailk-q3": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "The user is on the phone and says it is all gone. What goes in the record?" },
    "ailk-o1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "Walk me through the worksheet in the order you would really fill it." },
    "ailk-f1": { name: "Marit Kovalenko", role: "SOC Shift Lead", line: "The privacy team wants one number for line four. Make it a number that holds." },
  },
  briefings: {
    // ── Reading 1: four leak paths and one DLP match ──
    "ailk-r1": [
      {
        kind: "sort",
        title: "Which Way Out?",
        teaches: "Sorting AI data leaks into the four paths of the first reading: input to a public tool, assistant output, output sent onward, and training or logging exposure. On the job the path decides which logs you pull first.",
        hints: [
          "Ask where the sensitive data was when it first reached the wrong place: in what a person typed, in what an assistant answered, or in what software did next.",
          "If an agent acted with a tool after the model answered, it is the onward path. If the data surfaced later from a provider's store, it is the training or logging path.",
        ],
        primer: {
          title: "Four ways data leaves through AI",
          points: [
            "**Input to a public tool**: someone pastes or uploads into an AI site the company does not control. First evidence: the DLP record and the web gateway row.",
            "**Assistant output**: the data reaches a person through an assistant's answer, with nothing sent outside. First evidence: the assistant's audit record.",
            "**Output sent onward**: an AI agent, an assistant that can call tools, sends model output outside. First evidence: the tool-call log.",
            "**Training or logging exposure**: a provider or a prompt log keeps the data and others reach it later. First evidence: provider terms and log access records.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A bank's agent drafts a reply to a customer and its mail tool attaches another customer's statement.",
              "The model answered correctly; the leak happened when a tool sent the output out. Path: output sent onward. Pull the tool-call log.",
            ],
          },
        },
        prompt: "Marit keeps a wall of past cases from Tessaly and its peers. Put each one under the path it leaked by. Wrong drops explain themselves.",
        buckets: [
          { id: "input", label: "Input to a public tool" },
          { id: "output", label: "Assistant output" },
          { id: "onward", label: "Output sent onward" },
          { id: "training", label: "Training or logging exposure" },
        ],
        items: [
          { id: "i1", text: "A medical writer pastes a draft section of a study report into a free AI rewriting site.", bucket: "input", why: "The person typed the content into a site Tessaly does not control. The DLP record and the gateway row are the first evidence." },
          { id: "i2", text: "A developer pastes a stack trace that holds a database password into an online AI code helper.", bucket: "input", why: "Again the leak is in what the person sent. It also hands over a secret, which matters later for recall." },
          { id: "i3", text: "The patient support chatbot on Tessaly's public website answers a caller's reimbursement question by reading out another patient's claim.", bucket: "output", why: "Nobody pasted or sent anything. The leak is in the answer itself: the bot retrieved one patient's record and spoke it to another." },
          { id: "i4", text: "A procurement agent drafts a supplier email and, with its mail tool, attaches Tessaly's internal cost model.", bucket: "onward", why: "The data left when the agent used a tool on the model's output. The tool-call log shows what was sent where." },
          { id: "i5", text: "A patient support agent posts a ticket summary, phone number included, to a public status page through its web tool.", bucket: "onward", why: "An agent's tool published the output. Nobody pasted anything into an outside site." },
          { id: "i6", text: "An AI vendor's prompt log, kept for debugging, is opened to the vendor's support staff, who can read Tessaly prompts.", bucket: "training", why: "The data was kept by the provider and others reached it later through the log." },
          { id: "i7", text: "Months after a researcher used an individual AI account, another user gets an answer quoting a Tessaly compound code.", bucket: "training", why: "The provider kept the content and it surfaced to someone else later. The provider's terms are where the case starts." },
          { id: "i8", text: "A sales lead uploads the key-account price list to an AI slide maker found through a web search.", bucket: "input", why: "A file was sent by a person to an outside AI site: the first path, with the endpoint DLP record as first evidence." },
        ],
        fieldNote: "In a case, write the path in the first line of the notes. It tells the next analyst which logs you pulled: Purview and gateway rows for input, the assistant's own interaction log for assistant output, the agent's tool-call log for onward sends.",
      },
      {
        kind: "reader",
        title: "Read One DLP Match",
        teaches: "Reading a Purview endpoint DLP audit record field by field: who acted, what the device did with the action, which sensitive information type matched, and how many distinct values were in it. It practises the second half of the first reading. On the job this is the first record behind every AI paste alert.",
        hints: [
          "Look for the field whose value is a person's address. What the device did sits under EndpointMetaData.",
          "Two numbers sit under SensitiveInformation. Read the primer's worked example again before you choose between them.",
        ],
        primer: {
          title: "The fields to read first",
          points: [
            "`Operation` **DlpRuleMatch**: a rule matched. The person's account is in `UserId`.",
            "`EndpointMetaData.EnforcementMode` is a number: 1 audit, 2 warn (block with override), 3 warn and bypass, 4 block, 5 allow (audit without alerts).",
            "`SensitiveInformationTypeName`: the kind of data that matched.",
            "`Count` and `UniqueCount`: two ways of counting the matched values. The example shows how they differ.",
          ],
          example: {
            label: "Worked example (made-up numbers)",
            lines: [
              "A paste with 10 different phone numbers, one of them on 6 rows: Count 15, UniqueCount 10.",
              "Ten people's numbers are in it.",
            ],
          },
        },
        prompt: "Before the evening rush, Marit hands you an older record from finance: a clerk tried to paste supplier bank details into an AI site. Read it, then answer each objective from the record itself.",
        source: "Microsoft 365 audit log · DlpRuleMatch · 12 Nov 2026 (UTC)",
        header: ["{"],
        lines: [
          '  "CreationTime": "2026-11-12T16:20:31",',
          '  "Operation": "DlpRuleMatch",',
          '  "RecordType": 63,',
          '  "UserKey": "DlpAgent",',
          '  "UserId": "r.thorsby@tessalypharma.example",',
          '  "EndpointMetaData.DeviceName": "TSL-LT-1876",',
          '  "EndpointMetaData.EnforcementMode": "4",',
          '  "PolicyDetails.PolicyName": "Tessaly - Finance data to AI sites",',
          '  "PolicyDetails.Rules.RuleName": "Bank details to Generative AI Websites",',
          '  "PolicyDetails.Rules.Severity": "Medium",',
          '  "PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.SensitiveInformationTypeName": "International Banking Account Number (IBAN)",',
          '  "PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.Count": 29,',
          '  "PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.UniqueCount": 11,',
          '  "PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.Confidence": 85',
        ],
        notes: {
          0: "CreationTime: when the match was recorded, in UTC.",
          1: "Operation: DlpRuleMatch says a rule matched.",
          5: "DeviceName: the laptop where the paste happened.",
          7: "PolicyName: the policy that holds the rule.",
          9: "Severity: the level the rule author set.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [4], task: "Tap the line that names the person who acted.", hint: "A person's address, in the tessalypharma domain.", why: "UserId holds the person's account: the finance clerk r.thorsby." },
          { id: "o2", type: "line", answer: [6], task: "Tap the line that tells you what the laptop did with the paste.", hint: "Look under EndpointMetaData.", why: "EnforcementMode 4 is block: the device stopped this paste, so it never reached the site. Record it as an attempt." },
          { id: "o3", type: "line", answer: [10], task: "Tap the line that says what kind of data matched.", hint: "It names a type of sensitive information.", why: "The sensitive information type: IBAN, a supplier bank account number." },
          { id: "o4", type: "value", answer: ["11"], task: "How many different bank account numbers were in the paste? Type the number.", hint: "Work it the way the primer's example does.", why: "UniqueCount 11: eleven distinct account numbers, some of them on several rows of the paste." },
        ],
        lesson: "Read who (UserId), what the device did (EnforcementMode), what kind of data (the sensitive information type) and how many distinct values (UniqueCount) before you decide anything.",
        fieldNote: "In Purview's audit log search these are DLP endpoint records. Export them when the case opens: the DLP alert dashboard keeps alerts for 30 days.",
      },
    ],

    // ── Drill before the graded triage of the workbook upload ──
    "ailk-ac1": [
      {
        kind: "queue",
        title: "Four Matches, Three Verdicts",
        teaches: "Separating a true positive, a benign true positive and a false positive on AI data loss alerts, using the Activity explorer row, the Justification, the content and the destination's status. It practises the verdict language of the first two readings. On the job the verdict decides whether a case opens or a rule gets tuned.",
        hints: [
          "Ask two questions in order: is the matched content the real kind of data the rule is for, and where did it go?",
          "Use Verify with IT on each alert. The owner of the data or of the workflow answers what the alert fields cannot.",
        ],
        primer: {
          title: "Three verdicts",
          points: [
            "**True positive**: real sensitive content went where it should not. Escalate.",
            "**Benign true positive**: the rule matched real content, and the owner confirms the use. Close with the reason.",
            "**False positive**: the rule fired on content that only looks like its target. Close and tune the rule.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A rule for passport numbers fires on a travel agent's paste into the agency's contracted booking assistant, on a ticket: benign true positive.",
              "It fires on a list of parcel tracking codes that share the passport format: false positive.",
            ],
          },
        },
        prompt: "Four Tessaly alerts from earlier in the week sit in Marit's training queue. Open each one, read the row and the context, use Verify with IT where you need the owner, and close or escalate it.",
        console: "SIEM · Incidents",
        actions: [
          { id: "esc", label: "Escalate: real data left", tone: "escalate" },
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
        ],
        alerts: [
          {
            id: "a1", time: "09:52", severity: "High", rule: "Research data to Generative AI Websites", entity: "n.brennecke (Medicinal Chemistry)",
            fields: [
              { k: "Activity", v: "PastedToBrowser" },
              { k: "TargetDomain", v: "transl8.example (AI translation site)" },
              { k: "EnforcementMode", v: "1 (audit, no warning shown)" },
              { k: "Justification", v: "(empty)" },
              { k: "Sensitive information type", v: "Tessaly Compound Code" },
              { k: "UniqueCount", v: "4" },
            ],
            context: "The rule is still in audit mode for its first month. The chemist's laptop pasted a synthesis route for an unpatented compound, according to the DLP administrator.",
            verify: { result: "unverified", message: "Research IT: transl8.example is not a Tessaly service and there is no contract with its provider. The research director confirms the route is live, unpublished work." },
            answer: "esc",
            why: "Audit mode stopped nothing, the content is real and unpublished, and it reached a site outside Tessaly's control. True positive: escalate, and ask for the rule to move out of audit mode.",
          },
          {
            id: "a2", time: "11:30", severity: "Medium", rule: "Subject data in AI prompts (audit)", entity: "s.okwuosa (Biostatistics)",
            fields: [
              { k: "Activity", v: "PastedToBrowser" },
              { k: "TargetDomain", v: "Microsoft 365 Copilot (Tessaly tenant)" },
              { k: "EnforcementMode", v: "1 (audit)" },
              { k: "Justification", v: "(none, audit only)" },
              { k: "Sensitive information type", v: "Tessaly Trial Subject ID" },
              { k: "UniqueCount", v: "17" },
            ],
            context: "Copilot is Tessaly's sanctioned assistant, inside the company's own tenant. The rule runs in audit mode to measure how subject data is used with it.",
            verify: { result: "confirmed", message: "Clinical data management: reformatting subject listings in Copilot is step 4 of the approved data review plan, and S. Okwuosa is on that study team." },
            answer: "btp",
            why: "The rule matched real subject IDs, so it worked. The destination is Tessaly's own sanctioned assistant and the owner confirms an approved workflow. Benign true positive: close and record the plan reference.",
          },
          {
            id: "a3", time: "14:47", severity: "Medium", rule: "Trial subject data to Generative AI Websites", entity: "d.pellegrini (Facilities)",
            fields: [
              { k: "Activity", v: "PastedToBrowser" },
              { k: "TargetDomain", v: "aiscribe.example" },
              { k: "EnforcementMode", v: "2 (warn, block with override)" },
              { k: "Justification", v: "Other: freezer inventory, no patient data" },
              { k: "Sensitive information type", v: "Tessaly Trial Subject ID" },
              { k: "UniqueCount", v: "12" },
            ],
            context: "Evidence copy: twelve ultra-low freezer asset tags that happen to share the subject ID format, each with a room number and a temperature. No names, no dates of birth, no clinical notes.",
            verify: { result: "confirmed", message: "Facilities: these are asset tags from the lab equipment register. They identify freezers, not people." },
            answer: "fp",
            why: "The tags name machines, not trial subjects, so the type matched look-alikes. False positive: close it and tune the type, for example by requiring a nearby keyword such as a study code.",
          },
          {
            id: "a4", time: "16:05", severity: "High", rule: "Confidential business data to Generative AI Websites", entity: "j.kirwan (Medical Affairs)",
            fields: [
              { k: "Activity", v: "FileUploadedToCloud" },
              { k: "TargetDomain", v: "slidemaker.example (AI slide maker)" },
              { k: "EnforcementMode", v: "2 (warn, block with override)" },
              { k: "Justification", v: "This is part of an established business workflow" },
              { k: "Sensitive information type", v: "Tessaly Confidential label" },
              { k: "File", v: "advisory_board_fees_2027.xlsx" },
            ],
            context: "The user was warned on the device and chose to continue, picking the built-in reason. The file lists the fees agreed with external advisers for next year.",
            verify: { result: "unverified", message: "Medical Affairs operations: no Tessaly process uses slidemaker.example, and fee lists may only be shared in the contract system. The workflow named in the override does not exist." },
            answer: "esc",
            why: "The override reason is the user's own pick from a list, and the owner says no such workflow exists. Real confidential content went to a site outside Tessaly's control: true positive, escalate.",
          },
        ],
        fieldNote: "In Microsoft Defender XDR the verdict is the alert's Classification: True positive, Informational, expected activity (the benign case), or False positive. Purview keeps the DLP alert itself for 30 days, so attach the evidence before you close.",
      },
    ],

    // ── Reading 2: three guards and the gateway row ──
    "ailk-r2": [
      {
        kind: "pathway",
        title: "The Route Out",
        teaches: "Placing endpoint, browser and network DLP on the real route a file takes from a laptop to an AI site, and knowing what each guard can see on the way. It practises the first part of the second reading. On the job it tells you which control should have a record of an upload, and so where to look.",
        hints: [
          "Start from the browser the file was uploaded in: only one desk-side guard works in that browser on an onboarded laptop.",
          "After the laptop, all web traffic passes the gateway, and the gateway runs one more check of its own before its policy acts.",
        ],
        primer: {
          title: "Three guards, three places",
          points: [
            "**Endpoint DLP** runs on an onboarded device and checks a paste or upload there. In Chrome and Firefox it needs the Microsoft Purview extension.",
            "**Browser DLP** inspects inside Microsoft Edge for Business, even on a device that is not onboarded. It does not see other browsers.",
            "**Network DLP** sits in a secure web gateway (SWG), a proxy for web traffic. With TLS inspection on, it opens the session and matches the request against DLP dictionaries.",
            "The SIEM is not on the route at all: it reads the records the guards write afterwards.",
          ],
          example: {
            label: "Worked example (another route)",
            lines: [
              "A laptop in Edge for Business, not onboarded, uploads through a gateway that decrypts.",
              "Route: laptop, Browser DLP, gateway, dictionaries, site. Endpoint DLP never sees it, because the device is not onboarded.",
            ],
          },
        },
        prompt: "T. Havlicek in Regulatory Affairs uploads a file in Chrome, with the Purview extension, from the onboarded laptop TSL-LT-3302 to an AI site. Walk the file out of Tessaly guard by guard, in the order it meets them.",
        goal: "The AI site",
        nodes: [
          { id: "laptop", label: "TSL-LT-3302", sub: "onboarded · Chrome", x: 10, y: 50 },
          { id: "edp", label: "Endpoint DLP", sub: "Purview extension in Chrome", x: 30, y: 28 },
          { id: "bdlp", label: "Browser DLP", sub: "Edge for Business", x: 30, y: 74 },
          { id: "siem", label: "SIEM", sub: "reads records later", x: 50, y: 88 },
          { id: "swg", label: "Web gateway", sub: "TLS inspection on", x: 50, y: 48 },
          { id: "dict", label: "DLP dictionaries", sub: "on the decrypted request", x: 70, y: 26 },
          { id: "copilot", label: "Copilot", sub: "Tessaly tenant", x: 72, y: 74 },
          { id: "site", label: "AI site", sub: "no agreement", x: 90, y: 50 },
        ],
        edges: [
          ["laptop", "edp"],
          ["laptop", "bdlp"],
          ["edp", "swg"],
          ["edp", "siem"],
          ["bdlp", "swg"],
          ["swg", "dict"],
          ["swg", "copilot"],
          ["swg", "siem"],
          ["swg", "site"],
          ["dict", "site"],
        ],
        route: ["laptop", "edp", "swg", "dict", "site"],
        notes: {
          laptop: "The file starts on an onboarded laptop, in Chrome.",
          edp: "Endpoint DLP checks the upload on the device itself, before the file leaves the laptop. In Chrome it works through the Purview extension.",
          swg: "Every web request now passes the gateway, which writes one row per transaction.",
          dict: "TLS inspection is on, so the gateway opens the request and runs its DLP dictionaries before the policy acts.",
          site: "The file arrives at a site Tessaly has no agreement with. Two guards had a chance to see it on the way.",
        },
        traps: {
          bdlp: "Browser DLP inspects inside Edge for Business. This upload runs in Chrome, so that guard never sees it.",
          siem: "The SIEM is not on the wire. It only reads the records the guards write, after the file has gone.",
          copilot: "Copilot is Tessaly's sanctioned assistant, not where this file is going.",
          site: "Not yet: the gateway still has a step to run on this request before its policy decides.",
        },
        lesson: "Each guard sees only what passes its place: the desk guard on an onboarded device, the browser guard inside its own browser, the exit guard on sessions it decrypts. Know the route and you know which records an upload should have left.",
        fieldNote: "When an upload alert arrives, check the device's onboarding state and browser first. A missing endpoint record on an onboarded Chrome laptop often means the Purview extension is not installed.",
      },
      {
        kind: "intercept",
        title: "At the Exit",
        teaches: "Judging web gateway transactions to AI sites the way network DLP does: which ones carry sensitive content to a destination outside Tessaly's control, and which are reads, clean requests or sanctioned use. It practises the gateway fields of the second reading. On the job this is the call behind a block rule.",
        hints: [
          "Look at the method and the bytes up first: a page read sends almost nothing, a prompt or file travels in a POST.",
          "Then weigh two things together: did a dictionary match on the decrypted request, and is the destination Tessaly's own sanctioned assistant or an outside site?",
        ],
        primer: {
          title: "Reading a gateway transaction",
          points: [
            "`requestmethod`: prompts and uploads travel in **POST** requests. A GET reads a page.",
            "`dlpdictionaries` names the pattern sets, such as Source Code, that matched the request.",
            "Microsoft 365 Copilot in Tessaly's tenant is the sanctioned assistant. Tessaly has no agreement with any other AI provider.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "POST to an outside AI site, 300 KB up, dictionary Source Code matched: block.",
              "GET of the same site's home page, 700 bytes up, nothing matched: let it through.",
            ],
          },
        },
        prompt: "Transactions drop onto Tessaly's web gateway. Block each one that would carry sensitive content to a site outside Tessaly's control. Let the rest through.",
        protect: "Tessaly's web gateway",
        blockLabel: "Block",
        passLabel: "Let through",
        seconds: 11,
        items: [
          { id: "i1", text: "POST aiscribe.example", sub: "2,104,377 bytes up · dictionary: Medical Information · decrypted", bad: true, why: "A large upload with a medical data match, to a site Tessaly has no agreement with." },
          { id: "i2", text: "GET aiscribe.example", sub: "612 bytes up · no dictionary · decrypted", bad: false, why: "A page read. Almost nothing went up and nothing sensitive matched." },
          { id: "i3", text: "POST codehelper.example", sub: "18,440 bytes up · dictionary: Source Code · decrypted", bad: true, why: "Tessaly's source code going to an outside AI code helper. Confidential, and outside any agreement." },
          { id: "i4", text: "POST Microsoft 365 Copilot", sub: "Tessaly tenant · 22,018 bytes up · no dictionary", bad: false, why: "The sanctioned assistant, inside Tessaly's own tenant." },
          { id: "i5", text: "POST slidemaker.example", sub: "9,312 bytes up · no dictionary · decrypted", bad: false, why: "The gateway opened this request and no dictionary matched, so there is no sensitive content to stop here." },
          { id: "i6", text: "POST quillpad.example", sub: "1,402,551 bytes up · dictionary: Financial Statements · decrypted", bad: true, why: "Unpublished financial figures going to an outside AI writing site." },
          { id: "i7", text: "POST Microsoft 365 Copilot", sub: "Tessaly tenant · dictionary: Medical Information · pharmacovigilance team", bad: false, why: "Sensitive, but going to the sanctioned assistant in Tessaly's tenant. That is a case for the workflow owner, not a block at the exit." },
          { id: "i8", text: "POST aiscribe.example", sub: "96,230 bytes up · dictionary: Medical Information · same user, second upload", bad: true, why: "A second medical data upload to the same outside site. Each one is a separate transaction to stop." },
          { id: "i9", text: "GET learnhub.example", sub: "1,044 bytes up · no dictionary · category Education", bad: false, why: "A read of a training site. Nothing left." },
          { id: "i11", text: "POST updates.labsoft.example", sub: "3,180 bytes up · category Software Updates · TLS not inspected: certificate-pinned app", bad: false, why: "The lab software's updater checking in with its vendor. Not an AI site, and Tessaly's IT runs it on every lab PC." },
          { id: "i10", text: "POST transl8.example", sub: "38,114 bytes up · dictionary: Source Code · decrypted", bad: true, why: "Code pasted into an outside AI translation site. The site's purpose does not change what left." },
        ],
        lesson: "What leaves is in a POST, and what it carried is in the dictionary match. Sensitive content to an outside AI site is the one to stop; reads, requests with no match and the sanctioned tenant pass.",
        fieldNote: "In the gateway's logs these fields are requestmethod, requestsize, dlpdictionaries and action. A DLP rule there can block or allow per cloud application, so the tenant restriction for Copilot and the block for outside AI sites are two separate rules.",
      },
      {
        kind: "reader",
        title: "Read One Gateway Row",
        teaches: "Reading a web gateway row for an AI upload field by field: the method, the site and its category, whether the session was opened, what matched and what the policy did. It practises the gateway table of the second reading on another user's row. On the job it confirms whether an AI upload really left.",
        hints: [
          "Each objective names one thing; find the field whose name says it. The primer lists what each field holds.",
          "The policy's decision and the HTTP status are two separate fields. Inspection is a yes or no field.",
        ],
        primer: {
          title: "The fields of one transaction",
          points: [
            "`hostname`, `appname`, `urlcategory`: the site, the cloud application and the category the gateway assigned.",
            "`requestmethod`: the HTTP method. `requestsize` and `responsesize`: bytes in the request and in the response.",
            "`ssldecrypted`: whether the encrypted session was opened for inspection. `dlpdictionaries`: the pattern sets that matched.",
            "`action`: what the policy did, Allowed or Blocked.",
          ],
          example: {
            label: "Worked example (made-up row)",
            lines: [
              "hostname wiki.example · urlcategory Reference · requestmethod GET · action Allowed.",
              "A page read from a reference site, let through by the policy.",
            ],
          },
        },
        prompt: "Marit pulls an older gateway row from Regulatory Affairs. Read it, then answer each objective from the row itself.",
        source: "Web gateway log feed · 19 Nov 2026",
        header: ["{"],
        lines: [
          '  "time": "Thu Nov 19 11:37:05 2026",',
          '  "user": "t.havlicek@tessalypharma.example",',
          '  "department": "Regulatory Affairs",',
          '  "devicehostname": "TSL-LT-3302",',
          '  "ClientIP": "10.44.15.22",',
          '  "hostname": "aiscribe.example",',
          '  "appname": "AIScribe",',
          '  "urlcategory": "Generative AI and ML Applications",',
          '  "requestmethod": "POST",',
          '  "requestsize": "734208",',
          '  "responsesize": "2290",',
          '  "status": "200",',
          '  "action": "Allowed",',
          '  "dlpdictionaries": "Medical Information",',
          '  "ssldecrypted": "Yes"',
        ],
        notes: {
          3: "devicehostname: the machine the request came from.",
          6: "appname: the cloud application the gateway recognised.",
          9: "requestsize: bytes sent from the client to the server, the upload.",
          10: "responsesize: bytes the server returned.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [8], task: "Tap the line that tells you this was an upload, not a page read.", hint: "Uploads and prompts travel with one HTTP method.", why: "requestmethod POST: content was sent to the server." },
          { id: "o2", type: "value", answer: ["aiscribe.example"], task: "Type the site the request went to.", hint: "The field that holds a domain name, not the application name.", why: "hostname names the site. appname is the gateway's name for the cloud application." },
          { id: "o3", type: "line", answer: [14], task: "Tap the line that tells you the encrypted session was opened for inspection.", hint: "A yes or no field near the end.", why: "ssldecrypted Yes: the gateway opened the session, so its dictionaries ran on the request itself." },
          { id: "o4", type: "line", answer: [12], task: "Tap the line that says what the policy did with the transaction.", hint: "Not the HTTP code.", why: "action Allowed: the gateway let the upload through. With a dictionary match beside it, the data left." },
          { id: "o5", type: "line", answer: [1], task: "Tap the line that says whose session passed the gateway.", hint: "An address in the company's own domain.", why: "user is the account that authenticated to the gateway. It does not say which account was signed in on aiscribe.example; that takes a contract fact and the user's own answer." },
        ],
        lesson: "Read the method, the site, the inspection flag, the match and the action, in that order. Together they say whether sensitive content went out.",
        fieldNote: "In a SIEM these rows arrive through the gateway's log streaming feed. Pivot from the row to the same device and minute in the endpoint DLP records.",
      },
    ],

    // ── Drill before the graded verdict on card numbers ──
    "ailk-ac2": [
      {
        kind: "sort",
        title: "Live or Sample?",
        teaches: "Telling signs of sample data from signs of live data, and spotting the facts that say nothing about the content at all. It practises the false positive part of the second reading. On the job it decides whether a DLP match is a leak or a match on data that belongs to nobody.",
        hints: [
          "For each fact, ask whether it describes the content itself, or only the alert, the transaction or the sender.",
          "Among the content facts, ask whether the values repeat or hold placeholders, or vary and agree with other real documents.",
        ],
        primer: {
          title: "Look at the content, not the alert",
          points: [
            "A DLP rule matches patterns, not meaning. Generated data can look exactly like real records to a rule.",
            "Generated data tends to repeat itself or carry obvious placeholders. Real records vary in the small details.",
            "Facts about the alert, the transaction or the destination describe the event, not the content.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A phone number rule fires on a file where every number sits in the reserved 555-0100 to 555-0199 range.",
              "Reserved numbers belong to nobody: the content is not what the rule exists for.",
            ],
          },
        },
        prompt: "A rule for trial subject data fired on a developer's upload of a subject file to an AI site. Marit has collected the facts. Put each under what it tells you about the content.",
        buckets: [
          { id: "sample", label: "Points to sample data" },
          { id: "live", label: "Points to live data" },
          { id: "none", label: "Says nothing about the content" },
        ],
        items: [
          { id: "i1", text: "Every subject in the file has the same site number and the same first visit date.", bucket: "sample", why: "Real enrolment spreads across sites and dates. One value copied down every row is what a generator produces." },
          { id: "i2", text: "Every date of birth in the file is 1 January 1970.", bucket: "sample", why: "One repeated default date is what generators and empty fields produce, not real people." },
          { id: "i3", text: "The dose column holds the word PLACEHOLDER on every row.", bucket: "sample", why: "Nobody doses a real patient with a placeholder. The file was built to fill a form." },
          { id: "i4", text: "The weights in the file differ row by row and match the clinic visit dates.", bucket: "live", why: "Small details that vary and agree with each other are what real records look like." },
          { id: "i5", text: "Adverse event notes differ row by row, with doses, dates and clinic names.", bucket: "live", why: "Varied, specific clinical detail is what real records look like. Escalate the question at once." },
          { id: "i6", text: "Several subject IDs appear in last month's monitoring visit report.", bucket: "live", why: "IDs that turn up in a real study document point to enrolled people." },
          { id: "i7", text: "The alert severity is High.", bucket: "none", why: "Severity is set by the rule's author. It is the same for real and generated content." },
          { id: "i8", text: "The gateway action is Allowed.", bucket: "none", why: "It says the transaction went through, not what was in it." },
          { id: "i9", text: "The request was 640 KB.", bucket: "none", why: "Size says how much went, not whether the records are real." },
          { id: "i10", text: "The developer works in the platform team.", bucket: "none", why: "Who sent it says nothing about what the rows contain." },
        ],
        fieldNote: "Signs in the content point the way; they do not close the case on their own. Write each sign you saw into the alert notes before you classify it.",
      },
    ],

    // ── Reading 3: the scoping worksheet ──
    "ailk-r3": [
      {
        kind: "worksheet",
        title: "Count What Really Left",
        teaches: "Measuring a leak from a web gateway export: keeping only one user's transactions that really sent content to the outside site, and counting each person once when a later file repeats IDs that already went out. It practises line four of the scoping worksheet in the third reading. On the job this number goes to the privacy function.",
        hints: [
          "First strike every row that is not this user's content reaching quillpad.example: check the user, the site, the method and the action of each row.",
          "Then read the caption again: one file that reached the site repeats IDs that an earlier row had already sent. Count those people once.",
        ],
        primer: {
          title: "Line four on a closed case",
          points: [
            "In a gateway row, `requestmethod` GET reads a page and `action` Blocked means the gateway stopped the transaction.",
            "The example below is a closed worksheet from another company. Read how its line four was worked out.",
          ],
          example: {
            label: "Closed case (another company, a support agent and an AI summariser)",
            lines: [
              "Line 1, completed? Two pastes went through; one more was cancelled at the warning.",
              "Line 2, what left: customer IDs with phone numbers, from the evidence copies.",
              "Line 3, where: a personal account on a site with no company agreement.",
              "Line 4, total: paste of 10 IDs, then 25 that include those 10. Unique customers: 10 + 15 = 25. The cancelled paste adds nothing.",
              "Line 5, recall: nothing to rotate. Line 6: handed to the incident lead and privacy at 10:40.",
            ],
          },
        },
        prompt: "An HR assistant, L. Varnholt, worked on a staff survey with quillpad.example, an AI writing site Tessaly has no agreement with. Marit pulled the web gateway rows for that afternoon. Work out line four for L. Varnholt from the rows.",
        caption: "Web gateway export · quillpad.example and the HR intranet site · 24 Nov 2026. The DLP administrator added the last column from the evidence copies. Different rows hold different IDs, except that the 14:16 and 14:20 rows carry the same survey file, which repeats the 22 IDs sent at 14:05.",
        columns: ["time (UTC)", "user", "hostname", "requestmethod", "requestsize", "action", "employee IDs (evidence copy)"],
        rows: [
          ["14:05:12", "l.varnholt", "quillpad.example", "POST", "41870", "Allowed", "22"],
          ["14:08:40", "l.varnholt", "quillpad.example", "GET", "1204", "Allowed", "0"],
          ["14:12:03", "p.lisowski", "quillpad.example", "POST", "66310", "Allowed", "18"],
          ["14:16:27", "l.varnholt", "hr.tessalypharma.sharepoint.example", "POST", "2811004", "Allowed", "53"],
          ["14:20:51", "l.varnholt", "quillpad.example", "POST", "2794330", "Allowed", "53"],
          ["14:29:15", "l.varnholt", "quillpad.example", "POST", "503117", "Blocked", "40"],
          ["14:41:38", "l.varnholt", "quillpad.example", "POST", "9620", "Allowed", "6"],
        ],
        questions: [
          { id: "q1", q: "How many of L. Varnholt's rows to quillpad.example sent no employee IDs out?", hint: "Check the method and the action of each of that user's rows to the site.", answer: ["2"], why: "The GET only loaded the editor page, and the gateway stopped the Blocked upload. Neither sent anyone's ID out." },
          { id: "q2", q: "How many unique employees' IDs did L. Varnholt send to quillpad.example?", hint: "Allowed POST rows of that user to that site only, and count the repeated IDs once.", answer: ["59"], why: "22 from the first request, 31 new from the survey file (53 minus the 22 already sent) and 6 from the last request. The SharePoint upload stayed inside Tessaly." },
          { id: "q3", q: "A colleague adds the IDs column of every Allowed POST to quillpad.example in the export. What total do they report?", hint: "Add every Allowed POST row to that site, whoever sent it, without removing anything.", answer: ["99"], why: "22 + 18 + 53 + 6 = 99. It counts the 22 people twice and adds another user's 18, which belong to a separate case." },
        ],
        fieldNote: "In the gateway's logs, filter on the user and the hostname for the session, keep requestmethod POST and action Allowed, then read the evidence copies for overlap before you add anything. Write the method next to the number in the case.",
      },
      {
        kind: "rush",
        title: "Can It Come Back?",
        teaches: "Telling which leaked items rotation can recall, because a new value makes the old one useless, and which can never be recalled. It practises the recall part of the third reading. On the job it decides what the case record says about recall and what to rotate first.",
        hints: [
          "Ask of each item: can Tessaly issue a new value so the leaked one stops working?",
          "Passwords, keys, tokens and secrets are issued by systems and can be replaced. Facts about people, results and recipes cannot be reissued.",
        ],
        primer: {
          title: "Recall has limits",
          points: [
            "**Rotation** replaces a leaked password or key so the old one stops working.",
            "It works only on values a system issues and can issue again.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A webhook signing secret pasted into a chatbot: rotate it, and the leaked copy is worthless.",
              "Customers' home addresses in the same paste: nothing to rotate. Record it as not recallable.",
            ],
          },
        },
        prompt: "Each card is something that left Tessaly through an AI tool. Call it fast: can rotation recall it? Wrong calls explain themselves.",
        seconds: 75,
        target: 10,
        trueLabel: "Rotate it",
        falseLabel: "Cannot rotate",
        cards: [
          { id: "c1", text: "A storage account access key in a pasted script", answer: true, why: "Regenerate the key and the leaked one stops working." },
          { id: "c2", text: "Trial subjects' dates of birth", answer: false, why: "Facts about people cannot be reissued. Not recallable." },
          { id: "c3", text: "A service account password in a config file", answer: true, why: "Reset the password and the old one is useless." },
          { id: "c4", text: "The synthesis route of an unpatented compound", answer: false, why: "A trade secret stays known once it is out. Nothing to rotate." },
          { id: "c5", text: "A personal access token for the code repository", answer: true, why: "Revoke it and issue a new one." },
          { id: "c6", text: "Free-text adverse event notes", answer: false, why: "Clinical details about people cannot be changed." },
          { id: "c7", text: "Employees' home addresses from an HR export", answer: false, why: "Personal data. Nothing to rotate." },
          { id: "c8", text: "An API key for a lab instrument vendor portal", answer: true, why: "Rotate it at the vendor, and the leaked key stops working." },
          { id: "c9", text: "A VPN pre-shared key in a support prompt", answer: true, why: "Change the shared key on both ends." },
          { id: "c10", text: "Unpublished efficacy results for a submission", answer: false, why: "Results cannot be reissued. Record them as not recallable." },
          { id: "c11", text: "A database connection string with its password", answer: true, why: "Change the password in the connection string and the copy fails." },
          { id: "c12", text: "Patient names from a support ticket", answer: false, why: "Names cannot be rotated." },
          { id: "c13", text: "The client secret of an app registration", answer: true, why: "Delete the secret and add a new one." },
          { id: "c14", text: "The batch history of a manufacturing lot", answer: false, why: "A record of what happened cannot be reissued." },
        ],
        lesson: "Secrets that systems issue can be rotated, and then the leaked copy is worthless. Facts about people, results and recipes stay known once they are out.",
        fieldNote: "Rotate leaked secrets first, with the owner of each system, and write the time of each rotation in the case.",
      },
    ],
  },
};

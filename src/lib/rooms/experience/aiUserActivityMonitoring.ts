import type { RoomExperience } from "./types";

// "Operation Second Draft" for the "ai-user-activity-monitoring" room.
// Script: docs/campaign/112-ai-user-activity-monitoring.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Harbourline Insurance and Dana Whitlock, as in the readings and graded tasks.
// Signature mechanic: the assistant's audit record read as evidence, in its two layers (the activity
// record versus the conversation text), with a spotdiff that lays two CopilotInteraction records of one
// handler side by side, first draft and second draft of a settlement letter, and asks which differences
// change what the record proves.
// Game mix: deduce + spotdiff + tune, plus reader, anatomy, queue, trace, sort and worksheet.
// Lab data differs from the graded tasks. The record-reading lab is Jude Farrant in Outlook on 4 Nov
// with a failed resource read, never Rhea Osei in BizChat (la1); it asks AppHost, Contexts, UserType and
// Status, not ThreadId, the label meaning or ClientIP. The spotdiff follows Owen Halloway's letter for
// claim HL-50977 on 10 and 11 Nov. The Claude labs use Hanne Ostrom, whose address changed under a
// naming standard on 1 Sep (la2 is a marriage in October), and a tune on viewed loads per user-hour
// (q2 is eleven loads of one chat). A feed reader on 20 Oct teaches the collector stream matched to the
// register (then the pre-rotation key) and the file-name lookup, on other keys and file ids (ac1, la2). The queue drills a Copilot rule on labeled files read from outside
// addresses, never a compliance_api_accessed rule or the collector key (ac1). The trace pivots from a
// Copilot record to SharePoint FileAccessed to the sign-in log; the ordering of the chain is never asked
// (o1). The sort tests other limits (feature enabled late, retention, missing file names, ClientIP) and
// says only that the text lives outside the audit record; the delay of q3 and the source of q4 are never asked. The boss drill groups Jude's morning by ThreadId and counts; it never asks which
// other file sat beside a named one (f1).

export const AI_USER_ACTIVITY_MONITORING: RoomExperience = {
  roomId: "ai-user-activity-monitoring",
  codename: "Operation Second Draft",
  theme: "seconddraft",
  handler: { name: "Dana Whitlock", role: "SOC Lead, Harbourline Insurance" },
  briefing: [
    "Harbourline Insurance. The claims department drafts its letters with Microsoft 365 Copilot; the subrogation lawyers work in Claude Enterprise.",
    "A settlement letter went out in its second draft quoting a diagnosis that belongs to another claimant.",
    "Every prompt left an audit slip. None of the slips holds a single word of what was typed.",
    "Dana Whitlock wants an analyst who can say what the slips prove, and what they never will.",
  ],
  mission: "Read a Copilot record field by field, compare two drafts' records, read a Claude Enterprise activity, attribute it to the right account, triage the labeled-file rule, chain a record to SharePoint and the sign-in log, and group a morning into conversations.",
  estimate: "~50 min",
  look: { primary: "#d8b4fe", secondary: "#67e8f9", warn: "#fb7185" },
  scene: "facilityseconddraft",
  layout: "facility",
  stations: [
    {
      id: "slip",
      label: "The Slip",
      topic: "Two layers · the audit envelope · CopilotEventData · AccessedResources · the ClientIP caution",
      tagline: "What the assistant wrote down",
      building: "archive",
      taskIds: ["aiua-r1", "aiua-q1", "aiua-la1"],
    },
    {
      id: "vendor",
      label: "The Second Vendor",
      topic: "The Claude Enterprise activity record · actor types · user_id as join key · the four reading rules",
      tagline: "Same idea, different names",
      building: "office",
      taskIds: ["aiua-r2", "aiua-la2", "aiua-m1", "aiua-q2"],
    },
    {
      id: "nightkey",
      label: "The Night Key",
      topic: "A detection rule on assistant activity · true positive, benign true positive and false positive",
      tagline: "No name, no email, two in the morning",
      building: "emergency",
      taskIds: ["aiua-ac1"],
    },
    {
      id: "chain",
      label: "The Chain",
      topic: "Pivoting user to thread to file · SharePoint FileAccessed · retention and delay · what not to conclude",
      tagline: "One record is a moment, a chain is an answer",
      building: "lab",
      taskIds: ["aiua-r3", "aiua-q3", "aiua-f1"],
    },
    {
      id: "draft",
      label: "The Director's Question",
      topic: "Run the chain on an audit export · count conversations by ThreadId · write what the records show and what they cannot",
      tagline: "Answer only what the records prove",
      building: "vault",
      taskIds: ["aiua-mx1"],
      boss: true,
    },
  ],
  personas: {
    "aiua-q1": { name: "Dana Whitlock", role: "SOC Lead", line: "The handover note reads well. Check it against the record before you sign it." },
    "aiua-la1": { name: "Dana Whitlock", role: "SOC Lead", line: "Read it aloud, field by field. Then tell me what it cannot say." },
    "aiua-la2": { name: "Dana Whitlock", role: "SOC Lead", line: "Different vendor, different shape. Same questions." },
    "aiua-m1": { name: "Dana Whitlock", role: "SOC Lead", line: "Six fields, six questions. Put each where it belongs." },
    "aiua-q2": { name: "Dana Whitlock", role: "SOC Lead", line: "A colleague has a theory about these activities. Is it the accurate one?" },
    "aiua-ac1": { name: "Dana Whitlock", role: "SOC Lead", line: "The new rule fired overnight. Work it through before you label it." },
    "aiua-q3": { name: "Dana Whitlock", role: "SOC Lead", line: "An empty search and a handler who says otherwise. What do you write down?" },
    "aiua-f1": { name: "Dana Whitlock", role: "SOC Lead", line: "Six records, one morning. Find the conversation, then read the rest of it." },
  },
  briefings: {
    // ── Reading 1: the Copilot record ──
    "aiua-r1": [
      {
        kind: "reader",
        title: "Read a Copilot Record from Outlook",
        teaches: "Reading a CopilotInteraction record from the unified audit log field by field: the hosting app, what was open, whether the account is a regular user, and the outcome of each resource read. It practices the envelope and CopilotEventData tables of the first reading. On the job this is the first record you open for any question about the assistant.",
        hints: [
          "The application sits in CopilotEventData; the account type sits in the envelope, beside UserId.",
          "Contexts holds what the user had open, and every AccessedResources entry carries its own Status, success or failure.",
        ],
        primer: {
          title: "Envelope first, then the AI block",
          points: [
            "The **envelope** is shared by every Microsoft 365 audit record: `Id`, `CreationTime` (UTC), `UserId`, `UserType` (0 a regular user, 2 an administrator), `ClientIP`, `Workload`.",
            "The **AI block**, `CopilotEventData`, says where the chat ran (`AppHost`), what was open (`Contexts`), which conversation (`ThreadId`) and what Copilot read (`AccessedResources`).",
            "Each resource entry has its own `Action` and `Status`. A `failure` means Copilot tried and was not allowed, so nothing from that file reached the answer.",
            "The record is the visitor book, not the conversation: message identifiers, never the words.",
          ],
          example: {
            label: "Worked example (a made-up record)",
            lines: [
              "`\"AppHost\": \"Excel\"`, `\"UserType\": 2`",
              "An administrator used Copilot inside Excel.",
              "`{ \"Name\": \"Budget.xlsx\", \"Status\": \"success\" }`: Copilot read the workbook to answer.",
            ],
          },
        },
        prompt: "Dana pulls a record from 4 November: Jude Farrant, a claims handler, asked Copilot something while reading an email about claim HL-50812. Read the record, then answer each objective from the lines themselves.",
        source: "Unified audit log · Operation CopilotInteraction · RecordType 261 · 4 Nov 2026 (UTC)",
        header: ["{"],
        lines: [
          '  "Id": "8f2d6a1c-4b70-4e93-a5d8-1c7e09b3f264",',
          '  "CreationTime": "2026-11-04T08:47:12",',
          '  "Operation": "CopilotInteraction",',
          '  "RecordType": 261,',
          '  "Workload": "Copilot",',
          '  "UserId": "j.farrant@harbourline.example",',
          '  "UserType": 0,',
          '  "ClientIP": "203.0.113.24",',
          '  "CopilotEventData.AppHost": "Outlook",',
          '  "CopilotEventData.Contexts": [{ "Id": "https://outlook.office.com/mail/id/AAMkAGQ3ZTk4LWM1", "Type": "Email" }],',
          '  "CopilotEventData.ThreadId": "19:Rk2xNp7WqLc4TzVb9MdHy3GsJa6eFu0K@thread.v2",',
          '  "CopilotEventData.Messages": [{ "Id": "1793782032418", "isPrompt": true }, { "Id": "1793782035077", "isPrompt": false }],',
          '  "CopilotEventData.AccessedResources[0]": { "Name": "Repair-Estimate-HL-50812.pdf", "Type": "pdf", "Action": "Read", "Status": "success" },',
          '  "CopilotEventData.AccessedResources[1]": { "Name": "Fraud-Referrals-Register.xlsx", "Type": "xlsx", "Action": "Read", "Status": "failure" },',
          '  "CopilotEventData.AISystemPlugin": []',
        ],
        notes: {
          0: "Id: unique to this one audit record. It matches nothing else, but it is what you hand the compliance team later.",
          1: "CreationTime: when the record was generated.",
          2: "Operation: CopilotInteraction, one record per prompt and its answer.",
          5: "UserId: the sign-in name (UPN) of the person who used Copilot.",
          7: "ClientIP: the address recorded for the request.",
          10: "ThreadId: the conversation. Records with the same value belong to one conversation.",
          11: "Messages: one entry per prompt or response, with an Id and an isPrompt flag. Identifiers only, never the words.",
          12: "A resource Copilot read successfully to answer.",
          14: "AISystemPlugin: empty, so no plugin or agent was involved.",
        },
        objectives: [
          { id: "o1", type: "value", answer: ["Outlook"], task: "Type the name of the application that hosted this chat.", hint: "AppHost names an application, not a device.", why: "AppHost is Outlook: Jude asked Copilot from inside the mail client. In the Copilot Chat client the value would be BizChat." },
          { id: "o2", type: "line", answer: [9], task: "Tap the line that shows what Jude had open when the prompt was sent.", hint: "Where the user was, not what Copilot read.", why: "Contexts points at the email that was open. AccessedResources is what Copilot read; Contexts is where the user stood." },
          { id: "o3", type: "line", answer: [13], task: "Copilot tried to read one file and was not allowed. Tap that line.", hint: "Compare the Status of each resource entry.", why: "Status failure: Copilot could not read the fraud referrals register. Nothing from it reached the answer." },
          { id: "o4", type: "line", answer: [6], task: "Tap the line that tells you whether this account is a regular user or an administrator.", hint: "It is a number in the envelope.", why: "UserType 0 is a regular user. A 2 would mean an administrator, worth a second look on any sensitive read." },
        ],
        lesson: "Read the envelope for who, when and from where, then CopilotEventData for app, context, conversation and resources. Read each resource's Status before you claim a file reached the answer, and never claim the words: they are not in the record.",
        fieldNote: "In Microsoft Purview Audit, search Activities for \"Interacted with Copilot\"; in Microsoft Sentinel the Copilot connector writes them to the CopilotActivity table (RecordType CopilotInteraction, ActorName, SrcIpAddr, AppHost, LLMEventData). The next step is usually a ThreadId search for the rest of the conversation.",
      },
    ],

    // ── Drill before the graded record read: two records, two drafts ──
    "aiua-la1": [
      {
        kind: "spotdiff",
        title: "First Draft, Second Draft",
        teaches: "Comparing two CopilotInteraction records of the same person and telling the differences that change the evidence (a new resource, a new address) from those every new record has (Id, time, message ids, a new thread). It practices the AccessedResources entry and the ClientIP caution of the first reading. On the job it is how you explain why one answer differed from another.",
        hints: [
          "Every new record gets a new Id, a new time and new message identifiers. Look past those to what the assistant read and where the request came from.",
          "Read both AccessedResources entries in full, Name and SiteUrl, and compare the folder in the path with the claim the letter is for.",
        ],
        primer: {
          title: "Differences that matter, differences that do not",
          points: [
            "Some fields differ on **every** record: `Id`, `CreationTime`, message `Id` values, and `ThreadId` when a new session starts. On their own they prove nothing.",
            "A different **resource** changes what the answer could contain: Copilot can only repeat what it read.",
            "A **SensitivityLabelId** on an entry means the file carries a label, such as Confidential.",
            "A different **ClientIP** is a lead. Confirm it in the identity provider's sign-in log before you say where anyone was.",
          ],
          example: {
            label: "Worked example (two sign-in records)",
            lines: [
              "Monday and Tuesday: different record ids and times. Expected.",
              "Tuesday: a new device name and a new address. Those two are the lines to follow up.",
            ],
          },
        },
        prompt: "Owen Halloway drafted the settlement letter for claim HL-50977 with Copilot in Word. The first draft was fine. The second draft quoted a diagnosis that belongs to another claimant. Dana lays the two CopilotInteraction records side by side. Tap the lines in the second record that change what it proves.",
        goodTitle: "First draft · 10 Nov 2026 · CopilotInteraction",
        suspectTitle: "Second draft · 11 Nov 2026 · CopilotInteraction",
        hud: "Tap every line of the second record that changes what it proves",
        sameLine: "This line is the same in both records.",
        winTitle: "Every meaningful difference found",
        good: [
          '"Id": "5b0e7c2d-91a4-4f6b-8d37-e2c1a9f04b68",',
          '"CreationTime": "2026-11-10T14:02:51",',
          '"Operation": "CopilotInteraction", "RecordType": 261,',
          '"UserId": "o.halloway@harbourline.example", "UserType": 0,',
          '"ClientIP": "203.0.113.24",',
          '"AppHost": "Word",',
          '"Contexts": [{ "Id": ".../2026/HL-50977/Settlement-Letter-HL-50977.docx", "Type": "docx" }],',
          '"ThreadId": "19:Wd4nKq8TzLr2PvXc7MbYh5GsFa3eJu1N@thread.v2",',
          '"Messages": [{ "Id": "1794319371204", "isPrompt": true }, { "Id": "1794319374930", "isPrompt": false }],',
          'AccessedResources[0]: { "Name": "Claim-HL-50977-notes.docx", "Action": "Read", "Status": "success" }',
          'AccessedResources[0].SiteUrl: ".../Claims/Shared%20Documents/2026/HL-50977/Claim-HL-50977-notes.docx"',
          'AccessedResources[1]: { "Name": "Settlement-Guidelines-2026.pdf", "Action": "Read", "Status": "success" }',
          'AccessedResources[1].SiteUrl: ".../ClaimsPolicy/Shared%20Documents/Settlement-Guidelines-2026.pdf"',
        ],
        suspect: [
          '"Id": "c47a1e09-3d6b-4b2f-9e58-0a8f6d21c7b3",',
          '"CreationTime": "2026-11-11T09:12:40",',
          '"Operation": "CopilotInteraction", "RecordType": 261,',
          '"UserId": "o.halloway@harbourline.example", "UserType": 0,',
          '"ClientIP": "198.51.100.73",',
          '"AppHost": "Word",',
          '"Contexts": [{ "Id": ".../2026/HL-50977/Settlement-Letter-HL-50977.docx", "Type": "docx" }],',
          '"ThreadId": "19:Gq7sMv3RbNx8KdTw2LcZp6HyEj4fAo9U@thread.v2",',
          '"Messages": [{ "Id": "1794388360158", "isPrompt": true }, { "Id": "1794388363702", "isPrompt": false }],',
          'AccessedResources[0]: { "Name": "Claim-HL-50977-notes.docx", "Action": "Read", "Status": "success" }',
          'AccessedResources[0].SiteUrl: ".../Claims/Shared%20Documents/2026/HL-50977/Claim-HL-50977-notes.docx"',
          'AccessedResources[1]: { "Name": "Claim-HL-50431-medical.pdf", "Action": "Read", "Status": "success", "SensitivityLabelId": "4e81b7c3-6a2d-4f19-8c05-b93e1d7a2f46" }',
          'AccessedResources[1].SiteUrl: ".../Claims/Shared%20Documents/2026/HL-50977/Claim-HL-50431-medical.pdf"',
        ],
        diffs: [
          { line: 4, why: "A different address from the first draft, and not Harbourline's office egress. It is a lead, not a location: confirm it against the sign-in log before anyone says where Owen was." },
          { line: 11, why: "Copilot read a labeled medical file of another claim, HL-50431, while drafting this letter. The assistant can only repeat what it read: this is where the foreign diagnosis came from." },
          { line: 12, why: "The path explains it. The HL-50431 file sits inside the HL-50977 folder, so Copilot found it as part of this claim. The next question is who put it there." },
        ],
        decoys: [
          { line: 0, why: "Every audit record has its own Id. A new one is expected." },
          { line: 1, why: "A later session, a later time. On its own it proves nothing." },
          { line: 7, why: "Opening the document on another day started a new conversation, so a new ThreadId is ordinary. It tells you which records to group, not that anything is wrong." },
          { line: 8, why: "Message identifiers are new for every prompt and answer. They identify messages, never their words." },
        ],
        lesson: "Two records of one person always differ in Id, time and message ids. The differences that change the evidence are in AccessedResources (what the answer could contain) and ClientIP (a lead to confirm). Read the SiteUrl as well as the Name: the path can tell you more than the file name.",
        fieldNote: "In Purview Audit, export both records and compare the AuditData JSON. In Sentinel, two CopilotActivity rows can be compared by expanding LLMEventData.AccessedResources with mv-expand. A changed resource leads to the SharePoint audit of that file; a changed address leads to SigninLogs.",
      },
    ],

    // ── Reading 2: the Claude Enterprise activity ──
    "aiua-r2": [
      {
        kind: "anatomy",
        title: "One Claude Activity, Field by Field",
        teaches: "Reading a Claude Enterprise Compliance API activity: its type, the actor block and which fields come with each actor type, and the chat, file or project it is about. It practices the activity record and actor tables of the second reading. On the job it is how you read every row your SIEM collector stores from the Activity Feed.",
        hints: [
          "Start with type for what happened, then actor.type, which decides which other actor fields exist.",
          "The ids at the bottom name the chat and the project. Compare them with the Copilot fields you already know.",
        ],
        primer: {
          title: "One activity, three parts",
          points: [
            "**What and when**: `id`, `created_at`, `type`.",
            "**Who**: the `actor` block. `actor.type` decides its fields: a `user_actor` has an email address, a user id, an address and a user agent; an `api_actor` has an `api_key_id` instead of a person.",
            "**About what**: `claude_chat_id`, `claude_file_id`, `claude_project_id`.",
            "No prompt and no answer: the feed holds activity, never conversation text.",
          ],
          example: {
            label: "Worked example (a made-up activity)",
            lines: [
              "`type: claude_project_created`, `actor.type: user_actor`, `actor.email_address: a.ng@example.org`",
              "A signed-in member created a project. The project id names it; the record says nothing of what is inside.",
            ],
          },
        },
        prompt: "Hanne Ostrom, subrogation counsel, starts a chat in the team's recoveries project. Dana opens the activity the SIEM stored a minute later. Scan each field.",
        source: "Claude Enterprise · Compliance API Activity Feed · via Harbourline SIEM collector",
        fields: [
          { key: "id", value: "activity_01Ry4KcPw8VzNt3LdQm6HbXs2F", label: "Activity id", note: "Unique to this one activity. Quote it in your notes." },
          { key: "created_at", value: "2026-11-09T13:05:17Z", label: "When", note: "When the activity occurred, in UTC (the Z). Line it up with other sources." },
          { key: "type", value: "claude_chat_created", label: "What happened", note: "A new chat was started. Other types include claude_file_uploaded, claude_chat_viewed and compliance_api_accessed." },
          { key: "organization_uuid", value: "b81d04e6-2c5f-4a39-97d0-4e6f1a2c83b5", label: "Organization", note: "The organization in which the activity occurred." },
          { key: "actor.type", value: "user_actor", label: "Kind of actor", note: "A signed-in person. That is why the email, user id, address and user agent fields below exist." },
          { key: "actor.email_address", value: "h.ostrom@harbourline.example", label: "Email now", note: "The email address on the account when the activity was written." },
          { key: "actor.user_id", value: "user_01Tn6VbRq3KxLm8ZcWd2PsHf5J", label: "Stable id", note: "Does not change when the email or display name changes. The join key." },
          { key: "actor.ip_address", value: "203.0.113.24", label: "Address", note: "The address the request came from. Use it to search network and VPN logs." },
          { key: "actor.user_agent", value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", label: "Client", note: "The text the browser sends to describe itself." },
          { key: "claude_chat_id", value: "claude_chat_01Hx5PmTq9WcLr2NvKd7BzYs4G", label: "The chat", note: "The Claude counterpart of Copilot's ThreadId: every activity about this chat carries it." },
          { key: "claude_project_id", value: "claude_proj_01Lc8NwRt4KzQm7XbVp3DhGs6J", label: "The project", note: "The project the chat lives in. With claude_file_id, the counterpart of AccessedResources." },
        ],
        summary: "A signed-in member, user_01Tn6…5J, started a chat in a project from the office at 13:05 UTC. Who, when, where and which chat: yes. What she asked: not in this record.",
        fieldNote: "Harbourline's collector writes these activities to the SIEM as flattened fields (actor.user_id, claude_chat_id). From a chat id, the next pivot is every activity with the same claude_chat_id; from the user id, every activity of that member.",
      },
      {
        kind: "tune",
        title: "Count Chats, Not Loads",
        teaches: "Tuning a detection on Claude Enterprise viewed activities so it counts distinct chats rather than raw loads, because a viewed activity means an app loaded content and repeated loads are not deduplicated. It practices reading rule 2 of the second reading. On the job it keeps a bulk-access rule from paging on a browser tab that refreshes.",
        hints: [
          "Compare the normal hours with the others: which of the two numbers really separates them?",
          "A tab that reloads one chat all hour produces many viewed activities but only one chat. A threshold on raw loads cannot tell that apart from real breadth.",
        ],
        primer: {
          title: "Loads are not readers",
          points: [
            "`claude_chat_viewed` is written when a Claude app **loads** a chat. It does not prove a person read it.",
            "Repeated loads are **not deduplicated**: a reconnecting tab can write dozens in an hour.",
            "So a count of viewed activities measures the app's behavior. The number of **distinct** `claude_chat_id` values measures how much was touched.",
            "Each dial below is a minimum. The rule fires only when both are reached.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "A rule on raw web proxy hits fires on one tab polling a news site.",
              "The same rule on distinct domains per hour stays quiet on the tab and catches a crawler.",
            ],
          },
        },
        prompt: "Dana wants a rule for bulk access to chats in Claude Enterprise. Each row is one member's hour in the feed. Set the two minimums and deploy: catch the three hours that touch far more chats than normal work, with no false alarms.",
        eventColumn: "Member hour in the Activity Feed",
        dials: [
          { id: "views", label: "claude_chat_viewed activities in the hour", short: "viewed", min: 0, max: 60, step: 5, start: 20 },
          { id: "chats", label: "Distinct claude_chat_id values in the hour", short: "distinct chats", min: 1, max: 40, step: 1, start: 1 },
        ],
        mode: "all",
        events: [
          { id: "e1", label: "user_01Gd… (subrogation) · 10:00 to 11:00 · one long chat left open, tab reconnecting", bad: false, values: { views: 46, chats: 1 } },
          { id: "e2", label: "user_01Ws… (subrogation) · 11:00 to 12:00 · ordinary morning", bad: false, values: { views: 14, chats: 4 } },
          { id: "e3", label: "user_01Tn… (subrogation) · 09:00 to 10:00 · reviews five case chats before a hearing", bad: false, values: { views: 22, chats: 5 } },
          { id: "e4", label: "user_01Cf… (claims pilot) · 15:00 to 16:00 · two chats on a train Wi-Fi", bad: false, values: { views: 38, chats: 2 } },
          { id: "e5", label: "user_01Mb… (subrogation) · 22:00 to 23:00", bad: true, values: { views: 33, chats: 31 } },
          { id: "e6", label: "user_01Qa… (subrogation) · 01:00 to 02:00", bad: true, values: { views: 27, chats: 24 } },
          { id: "e7", label: "user_01Mb… (subrogation) · 23:00 to 00:00", bad: true, values: { views: 19, chats: 18 } },
        ],
        goal: { catch: 3, maxFalse: 0 },
        deploys: 3,
        lesson: "Raw viewed counts measure how often an app loaded content, and a reconnecting tab inflates them without anyone reading more. Breadth, the number of distinct chats, is what separates bulk access from a busy hour. Even then the rule proves loads, not reading: confirm with the member and the other activities.",
        fieldNote: "In the SIEM this is a summarize of claude_chat_viewed activities by actor.user_id per hour with dcount(claude_chat_id). Key the rule on user_id, not email, so it survives an address change. A hit leads to the member's other activities in the same hour.",
      },
      {
        kind: "reader",
        title: "The Feed Watching Itself",
        teaches: "Reading an Activity Feed export: telling the collector's own compliance_api_accessed stream from other activity by matching actor.api_key_id and address to the asset register, and finding the id a file lookup needs. It practices reading rules 3 and 4 of the second reading. On the job it is the first filter on every Claude Enterprise alert.",
        hints: [
          "Compare each api_actor row's key id and address with the register line above the export.",
          "File activities leave the name column empty. The value the metadata endpoint needs is in the column beside it.",
        ],
        primer: {
          title: "Two rules that trip new analysts",
          points: [
            "Most calls to the Compliance API write a `compliance_api_accessed` activity. Its actor is an `api_actor`: no email, just `actor.api_key_id`, which says which key made the call.",
            "A collector that polls the feed therefore fills it with its own activities. Match the key id and address to the asset register before you read anything into them.",
            "File activities never carry the file name: `filename` is null, empty or omitted. Pass `claude_file_id` to the file metadata endpoint with a Compliance Access Key that has the `read:compliance_user_data` scope.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "Register: key `apikey_A1` = backup exporter at 192.0.2.10.",
              "`compliance_api_accessed`, `apikey_A1`, 192.0.2.10 every 10 minutes: the exporter. The same type from another key: find its owner.",
            ],
          },
        },
        prompt: "20 October, the week before the SOC platform team rotated the collector's key. Register at the time: apikey_01Lr8WcNq5TzKd… = SIEM collector, running from the old data center at 198.51.100.30. Read the export, then answer from the lines.",
        source: "Claude Enterprise Activity Feed export · 20 Oct 2026 03:00 to 03:20 UTC",
        header: ["created_at, type, actor.type, actor id, actor.ip_address, claude_file_id, filename"],
        lines: [
          "03:00:04Z, compliance_api_accessed, api_actor, apikey_01Lr8WcNq5TzKd, 198.51.100.30, -, -",
          "03:02:51Z, claude_file_uploaded, user_actor, user_01Ws4KdNq8VbLz, 203.0.113.24, claude_file_01Pv6RmTk2XcHd9QwLn4BsZy7F, null",
          "03:05:03Z, compliance_api_accessed, api_actor, apikey_01Lr8WcNq5TzKd, 198.51.100.30, -, -",
          "03:07:40Z, compliance_api_accessed, api_actor, apikey_01Jm3XpVr7NcWb, 198.51.100.88, -, -",
          "03:10:04Z, compliance_api_accessed, api_actor, apikey_01Lr8WcNq5TzKd, 198.51.100.30, -, -",
          "03:15:02Z, compliance_api_accessed, api_actor, apikey_01Lr8WcNq5TzKd, 198.51.100.30, -, -",
          "03:16:19Z, claude_chat_viewed, user_actor, user_01Ws4KdNq8VbLz, 203.0.113.24, -, -",
          "03:20:03Z, compliance_api_accessed, api_actor, apikey_01Lr8WcNq5TzKd, 198.51.100.30, -, -",
        ],
        notes: {
          1: "A user upload. The file name column is null, as it always is for file activities.",
          6: "A viewed activity: an app loaded a chat.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 5, match: "apikey_01Lr8", task: "How many of these activities are the registered collector polling the feed?", hint: "Count one key id at one address.", why: "Five rows, every five minutes, from the registered key at the registered address: the collector reading the feed writes its own activities." },
          { id: "o2", type: "line", answer: [3], task: "Tap the compliance read that the register does not explain.", hint: "Same type, different key.", why: "Another key from another address. Here it was the new collector under test before the rotation, confirmed by the change record, but the register alone did not say so: the owner had to be found." },
          { id: "o3", type: "value", answer: ["claude_file_01Pv6RmTk2XcHd9QwLn4BsZy7F"], task: "Mia's upload has no name. Type the value you would pass to the file metadata endpoint.", hint: "It is an id, in the column beside the empty name.", why: "claude_file_id is the lookup value. The name comes from the metadata endpoint, with a Compliance Access Key scoped read:compliance_user_data." },
        ],
        lesson: "A collector that reads the feed shows up in it. Match api_actor rows to the register by key id and address before you judge them, and look file names up by claude_file_id: the feed never carries them.",
        fieldNote: "In the SIEM, keep a watchlist of registered Compliance Access Keys with their owner and address, and join compliance_api_accessed activities on actor.api_key_id. File names come from a separate metadata call, which the collector can enrich at ingest.",
      },
    ],

    // ── Drill before the graded Claude activity read ──
    "aiua-la2": [
      {
        kind: "deduce",
        title: "Which Account Is It?",
        teaches: "Attributing a Claude Enterprise activity to one account from its actor fields: actor.type first, then context, then the stable actor.user_id rather than an email that may have changed. It practices the actor table and the join-key rule of the second reading. On the job it decides whose history you pull before any interview.",
        hints: [
          "Each clue is a field from the activity. Strike out every account that field rules out before you ask for the next.",
          "An email in an old activity is the address the account had then. Check the column that shows each account's earlier address.",
        ],
        primer: {
          title: "Who an activity belongs to",
          points: [
            "`actor.type` comes first: a `user_actor` is a signed-in person, an `api_actor` is a key with no person behind it.",
            "`actor.email_address` is the address **at the time of the activity**. If the address changed since, an old activity shows the old one.",
            "`actor.user_id` never changes with the email or the display name. It is the value to join on and to settle identity.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A July activity shows `s.park@example.org`; today the directory lists `s.park-lee@example.org`.",
              "Same user_id in both: one person, one account, two addresses over time.",
            ],
          },
        },
        prompt: "An activity from 14 August shows a file uploaded to the Subrogation Recoveries project. Dana needs to know whose account it was before pulling any history. Reveal the clues one at a time, strike out who they rule out, and accuse with as few clues as you can.",
        nameColumn: "Account",
        columns: ["Actor kind", "user_id", "Email today", "Earlier email", "Team"],
        suspects: [
          { id: "s1", name: "Mia Seddon", cells: ["user_actor", "user_01Ws4KdNq8VbLz…", "m.seddon@harbourline.example", "none", "Subrogation"] },
          { id: "s2", name: "Felix Dorran", cells: ["user_actor", "user_01Gd9RtLm2XcWp…", "f.dorran@harbourline.example", "none", "Subrogation"] },
          { id: "s3", name: "Hanne Ostrom", cells: ["user_actor", "user_01Tn6VbRq3KxLm…", "h.ostrom@harbourline.example", "first.last format until 1 Sep", "Subrogation"] },
          { id: "s4", name: "Jude Farrant", cells: ["user_actor", "user_01Cf2HwTn7QsMd…", "j.farrant@harbourline.example", "none", "Claims (Claude pilot)"] },
          { id: "s5", name: "SIEM collector", cells: ["api_actor", "no user_id (key)", "no email", "none", "SOC platform"] },
        ],
        clues: [
          "actor.type is user_actor: a person signed in. No key made this upload.",
          "The Subrogation Recoveries project is shared with the subrogation team only. Nobody outside it can upload there.",
          "actor.email_address is written as firstname.lastname@harbourline.example. No account in today's directory uses that format.",
          "actor.user_id is user_01Tn6VbRq3KxLm8ZcWd2PsHf5J.",
        ],
        culprit: "s3",
        why: "The upload was made by a person (not the collector's key), inside a subrogation-only project (not the claims pilot), with an address in the old first.last format that only one subrogation member ever had. The user_id settles it: Hanne Ostrom's account, the same id she has today.",
        fieldNote: "In the SIEM, pull a member's full history with a filter on actor.user_id. Record the user_id in your case notes as the identifier.",
      },
    ],

    // ── Drill before the graded triage of a non-user actor ──
    "aiua-ac1": [
      {
        kind: "queue",
        title: "The Labeled-File Rule, Three Alerts",
        teaches: "Separating three outcomes of one rule on assistant activity: a true positive to escalate, a benign true positive that is authorized, and a false positive where the rule matched something it was never meant to. It practices applying the reading's fields to triage. On the job the label decides whether someone tunes the rule, closes the alert or wakes the on-call.",
        hints: [
          "First ask whether the record really is what the rule looks for: a successful read of a labeled file. Read the Status of the entry that matched.",
          "If the rule fired correctly, the question becomes authorization. Use Verify with IT to reach the owner and compare the sign-in log with ClientIP.",
        ],
        primer: {
          title: "Three labels, three meanings",
          points: [
            "**True positive**: the rule caught what it looks for, and nothing authorizes it. Escalate.",
            "**Benign true positive**: the rule caught what it looks for, and it is authorized. Close with the reason, keep the rule, and narrow it only around that exact known case.",
            "**False positive**: the rule matched something it should not. The rule is at fault and needs tuning.",
            "A missing name or an odd hour is not a verdict. Ownership and authorization are.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: mailbox forwarding to an outside domain. It fires for a shared mailbox under an approved ticket: benign true positive.",
              "It fires on a rule that forwards inside the company because the domain list was out of date: false positive.",
            ],
          },
        },
        prompt: "Harbourline's rule \"Copilot read a labeled file from an address outside Harbourline\" fired three times this week. Open each alert, read the fields, and close or escalate it the way Dana would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "6 Nov 19:20", severity: "Medium", rule: "Copilot labeled file read off network", entity: "j.farrant@harbourline.example",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "AppHost", v: "Teams" },
              { k: "ClientIP", v: "198.51.100.140" },
              { k: "AccessedResources.Name", v: "Claim-HL-50812-medical.pdf" },
              { k: "AccessedResources.SensitivityLabelId", v: "present (Confidential)" },
              { k: "AccessedResources.Status", v: "success" },
              { k: "SigninLogs, same hour", v: "198.51.100.140, Manchester, MFA satisfied, known device" },
            ],
            context: "HL-50812 is one of Jude's own claims. The rule looks for any labeled file read from an address outside Harbourline's ranges.",
            verify: { result: "confirmed", message: "Claims manager: Jude is at the loss adjusters' conference in Manchester from 5 to 7 November, travel logged, and works his own claims from the hotel." },
            answer: "btp",
            why: "The rule fired correctly: a real, successful read of a labeled file from outside. The owner confirms the travel and the sign-in log agrees. Benign true positive: close with the reason and keep the rule.",
          },
          {
            id: "a2", time: "8 Nov 10:05", severity: "Medium", rule: "Copilot labeled file read off network", entity: "r.kerrigan@harbourline.example",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "AppHost", v: "BizChat" },
              { k: "ClientIP", v: "198.51.100.22" },
              { k: "AccessedResources.Name", v: "Large-Loss-Reserves-2026.xlsx" },
              { k: "AccessedResources.SensitivityLabelId", v: "present (Highly Confidential)" },
              { k: "AccessedResources.Status", v: "failure" },
            ],
            context: "The rule's query matches any AccessedResources entry that has a SensitivityLabelId while ClientIP is outside Harbourline's ranges. It does not look at Status.",
            answer: "fp",
            why: "Status failure: Copilot was refused, so nothing was read. The rule was written for reads and matched an attempt that never happened. False positive: add Status == success to the rule.",
          },
          {
            id: "a3", time: "9 Nov 02:47", severity: "High", rule: "Copilot labeled file read off network", entity: "c.northam@harbourline.example",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "AppHost", v: "BizChat" },
              { k: "ClientIP", v: "198.51.100.205 (hosting provider range)" },
              { k: "AccessedResources", v: "14 labeled claim files in one ThreadId" },
              { k: "AccessedResources.Status", v: "success on all 14" },
              { k: "SigninLogs, same hour", v: "198.51.100.205, new device, single-factor sign-in" },
            ],
            context: "Callie Northam is a claims handler. Fourteen labeled claim files in one conversation is several times anything she did before.",
            verify: { result: "unverified", message: "Line manager: Callie has been on parental leave since 1 November with no remote work agreed, and nobody has been in touch with her." },
            answer: "esc",
            why: "The rule fired correctly, and nothing authorizes it: an account on leave, a hosting address, a new device and fourteen labeled files read in one conversation. True positive. Escalate and have the sessions revoked.",
          },
        ],
        fieldNote: "In Microsoft Sentinel the verdict is the incident's Classification: True positive, Benign positive or False positive. Benign positive is the portal's name for a benign true positive; record the reason in the closing comment.",
      },
    ],

    // ── Reading 3: the chain and its limits ──
    "aiua-r3": [
      {
        kind: "trace",
        title: "From Record to File to Sign-in",
        teaches: "Pivoting out of the AI log: from a CopilotInteraction record to the file's own SharePoint audit history by its full path, and to the identity provider's sign-in log to test ClientIP. It practices the chain and the SharePoint ObjectId rule of the third reading. On the job this is how a record becomes an explanation.",
        hints: [
          "In the Copilot table, the file name and the conversation are on the same row. In SharePoint, ObjectId is the full path, so compare the whole path, not the file name.",
          "In the sign-in log, a sign-in only places a person somewhere if it succeeded. Read ResultType as well as the address.",
        ],
        primer: {
          title: "Three logs, one value carried across",
          points: [
            "Copy a resource's `SiteUrl` from the Copilot record. In SharePoint and OneDrive audit records, `ObjectId` is the full path of the file, and the operation for a read is **FileAccessed**.",
            "The same file name can exist in two folders. Only the full path is one file.",
            "Copy `ClientIP` into the sign-in log (`SigninLogs`) for the same user and time. `ResultType` 0 is a successful sign-in; any other code is a failure.",
            "Write down each pivot: source record, value copied, search, UTC range.",
          ],
          example: {
            label: "Worked example (another file)",
            lines: [
              "SiteUrl `.../HR/Policies/Leave.docx` → SharePoint ObjectId `.../HR/Policies/Leave.docx`, FileAccessed: the same file.",
              "`.../HR/Archive/Leave.docx` has the same name in another folder: a different file.",
            ],
          },
        },
        prompt: "The second draft read the HL-50431 medical file. Dana wants the chain written up: the Copilot record, the file's own history, and where Owen really was. Click the row that answers each step.",
        lead: "Chain step 1 done: Owen Halloway resolved to UserId o.halloway@harbourline.example (UserKey 6c3e91b0-…), window 11 Nov 2026 08:00 to 11:00 UTC. Chain step 2 done: his CopilotInteraction records for that window are pulled below.",
        steps: [
          {
            id: "s1",
            ask: "Find the record in which Copilot read the HL-50431 medical file for Owen.",
            source: "Audit · CopilotInteraction · o.halloway · 11 Nov",
            columns: ["CreationTime", "AppHost", "ThreadId", "AccessedResources.Name", "AccessedResources.SiteUrl"],
            rows: [
              ["08:55:10", "BizChat", "19:Pc6m…Tq2A", "Motor-Claims-Guide-2026.pdf", ".../ClaimsPolicy/Shared Documents/Motor-Claims-Guide-2026.pdf"],
              ["09:12:40", "Word", "19:Gq7s…Ao9U", "Claim-HL-50431-medical.pdf", ".../Claims/Shared Documents/2026/HL-50977/Claim-HL-50431-medical.pdf"],
              ["09:31:02", "Word", "19:Gq7s…Ao9U", "(none)", ""],
              ["10:04:47", "Teams", "19:Bx9r…Lk5D", "Claim-HL-50431-notes.docx", ".../Claims/Shared Documents/2026/HL-50431/Claim-HL-50431-notes.docx"],
            ],
            answer: 1,
            why: "The 09:12:40 record in Word read the medical file, and its SiteUrl puts it in the HL-50977 folder. The 10:04 row is a different HL-50431 file, read later in Teams. The 09:31 row is the same conversation, with no file read.",
            learned: "09:12:40, Word, the HL-50431 medical file at a path inside the HL-50977 folder",
          },
          {
            id: "s2",
            ask: "Leave the AI log. Which SharePoint record is the read of that exact file at that moment?",
            source: "Audit · SharePoint · ObjectId contains Claim-HL-50431-medical.pdf",
            columns: ["CreationTime", "Operation", "UserId", "ObjectId"],
            rows: [
              ["2026-11-07 16:20:14", "FileUploaded", "claims-intake@harbourline.example", "https://harbourline.sharepoint.com/sites/Claims/Shared Documents/2026/HL-50977/Claim-HL-50431-medical.pdf"],
              ["2026-11-10 15:33:20", "FileAccessed", "j.farrant@harbourline.example", "https://harbourline.sharepoint.com/sites/Claims/Shared Documents/2026/HL-50431/Claim-HL-50431-medical.pdf"],
              ["2026-11-11 09:12:41", "FileAccessed", "o.halloway@harbourline.example", "https://harbourline.sharepoint.com/sites/Claims/Shared Documents/2026/HL-50977/Claim-HL-50431-medical.pdf"],
              ["2026-11-11 11:40:06", "FileAccessed", "d.whitlock@harbourline.example", "https://harbourline.sharepoint.com/sites/Claims/Shared Documents/2026/HL-50977/Claim-HL-50431-medical.pdf"],
            ],
            answer: 2,
            why: "Same full path, same user, one second after the Copilot record: FileAccessed for Owen. The 10 Nov row is the copy in the HL-50431 folder, a different file with the same name. The 11:40 row is Dana's own review. And the first row shows how the copy got there: the scanning intake uploaded it into the wrong folder on 7 November.",
            learned: "FileAccessed 09:12:41 at the same path; the copy was uploaded there by claims-intake on 7 Nov",
          },
          {
            id: "s3",
            ask: "ClientIP was 198.51.100.73. Which sign-in confirms where Owen worked from?",
            source: "SigninLogs · UserPrincipalName o.halloway · 10 to 11 Nov",
            columns: ["TimeGenerated", "UserPrincipalName", "IPAddress", "Location", "AppDisplayName", "ResultType"],
            rows: [
              ["2026-11-10 13:40:22", "o.halloway@harbourline.example", "203.0.113.24", "GB", "Microsoft Office", "0"],
              ["2026-11-11 08:49:02", "o.halloway@harbourline.example", "198.51.100.73", "GB", "Microsoft Office", "50126"],
              ["2026-11-11 08:52:40", "o.halloway@harbourline.example", "198.51.100.73", "GB", "Microsoft Office", "0"],
              ["2026-11-11 09:05:44", "j.farrant@harbourline.example", "203.0.113.24", "GB", "Microsoft Office", "0"],
            ],
            answer: 2,
            why: "A successful sign-in (ResultType 0) by Owen from the same address twenty minutes before the record. The 08:49 attempt failed with a wrong password, so on its own it places nobody. The 10 Nov row is the office address, the day before.",
            learned: "Owen signed in from 198.51.100.73 at 08:52: a home working day, not a stranger",
          },
        ],
        fieldNote: "In Purview Audit or Sentinel's OfficeActivity table, filter SharePoint records on OfficeObjectId equal to the SiteUrl. The sign-in check lives in Entra ID SigninLogs. Chain step 6 is needed only when the wording matters: the record Id values go on with a request for the text. Here the chain ends with a misfiled document for the claims team to move, not a security incident.",
      },
      {
        kind: "sort",
        title: "What the Trail Lets You Say",
        teaches: "Separating statements the assistant audit trail supports from those that need another source or more time: prompt text, location, viewed counts, empty searches and expired records. It practices the limits table and the \"what not to conclude\" list of the third reading. On the job it keeps your case notes from claiming more than the logs hold.",
        hints: [
          "Ask of each statement which field would prove it. If no field in the activity record holds it, it needs another source.",
          "Silence is the trickiest kind: a missing record may be late, expired, or never written. Check the time since the event and the retention period.",
        ],
        primer: {
          title: "What a record can and cannot carry",
          points: [
            "The trail proves **who, when, from which address, in which app, which conversation, which resources**.",
            "It never holds the words. They live outside the audit record, in the content layer.",
            "Copilot records typically appear 60 to 90 minutes after the event, with no guarantee, and are kept 180 days by default.",
            "ClientIP is a lead, and a viewed activity is an app load.",
          ],
          example: {
            label: "Worked example (a door badge log)",
            lines: [
              "\"Badge 4471 opened door B at 18:02\": the log supports it.",
              "\"She went in to fetch the contract\": the log cannot say why. Ask another source.",
            ],
          },
        },
        prompt: "Dana is reviewing case notes written this week. Sort each statement: does the trail itself support it, or does it need another source or more time?",
        buckets: [
          { id: "yes", label: "The trail supports it" },
          { id: "no", label: "Needs another source or more time" },
        ],
        items: [
          { id: "i1", text: "Copilot read Claim-HL-50431-medical.pdf for Owen at 09:12:40 UTC (Action Read, Status success).", bucket: "yes", why: "The resource entry shows the read and its outcome. That is exactly what AccessedResources records." },
          { id: "i2", text: "Owen typed \"add the claimant's diagnosis\" into Copilot.", bucket: "no", why: "No field of the record holds the words. The wording lives in the content layer, never in the audit record." },
          { id: "i3", text: "Owen was in Reading when he asked, because ClientIP is 198.51.100.73.", bucket: "no", why: "ClientIP alone is a lead. The successful sign-in in SigninLogs is what places him." },
          { id: "i4", text: "The 09:12:40 and 09:31:02 records belong to one conversation (same ThreadId).", bucket: "yes", why: "Records with the same ThreadId are one conversation. That is what the field is for." },
          { id: "i5", text: "Felix started a new chat at 10:14 UTC on 9 Nov (claude_chat_created, created_at 2026-11-09T10:14:03Z).", bucket: "yes", why: "type and created_at record exactly that. The activity says a chat was created and when, not what was asked in it." },
          { id: "i6", text: "Nobody in subrogation used Claude in June: the Activity Feed holds nothing before 2 July.", bucket: "no", why: "Harbourline first enabled the Compliance API on 2 July, and recording begins only then. An empty June says nothing about use." },
          { id: "i7", text: "Nobody in claims used Copilot in April: the audit search for April is empty.", bucket: "no", why: "April is more than 180 days ago, so default retention has already removed those records unless a longer policy or the SIEM kept them." },
          { id: "i8", text: "Owen's account sent the prompt from inside Word (UserId and AppHost).", bucket: "yes", why: "UserId names the account and AppHost the application. Both are in the record." },
          { id: "i9", text: "The file Felix uploaded on 3 Nov was called Recovery-Schedule.xlsx, per the claude_file_uploaded activity.", bucket: "no", why: "File activities never carry the name. It comes from the file metadata endpoint, looked up by claude_file_id with a Compliance Access Key." },
          { id: "i10", text: "Copilot was refused Large-Loss-Reserves-2026.xlsx for Rowan (Status failure).", bucket: "yes", why: "Status failure on the entry records the failed attempt. The record supports it, and it also shows nothing from that file reached the answer." },
        ],
        fieldNote: "A good case note lists, for each statement, the record Id or activity id it rests on. Anything about wording goes to the compliance team as a request with the record Id values; anything about location goes to SigninLogs.",
      },
    ],

    // ── Boss drill: group a morning by ThreadId ──
    "aiua-f1": [
      {
        kind: "worksheet",
        title: "Group the Morning by Thread",
        teaches: "Grouping CopilotInteraction records into conversations by ThreadId, whatever order the rows arrive in, and counting what each conversation read. It practices step 3 and step 4 of the third reading's chain. On the job it turns a flat list of records into the answer \"what did the assistant read in that conversation\".",
        hints: [
          "Ignore the order of the rows and the application for a moment. Read only the ThreadId column and mark which rows share a value.",
          "Rows next to each other in time can belong to different conversations, and one conversation can run across a whole morning. Count per ThreadId.",
        ],
        primer: {
          title: "A conversation is a ThreadId",
          points: [
            "Every record of one conversation carries the **same ThreadId**, however far apart in time.",
            "Rows that sit next to each other are not therefore the same conversation. Neither are rows in the same app.",
            "An empty AccessedResources is ordinary: Copilot answered without reading a file.",
          ],
          example: {
            label: "Worked example (made-up threads)",
            lines: [
              "09:00 thread A reads x.pdf · 09:02 thread B reads y.docx · 09:30 thread A reads z.xlsx",
              "Thread A read x.pdf and z.xlsx. y.docx belongs to another conversation, even though it sits between them.",
            ],
          },
        },
        prompt: "Jude Farrant's Copilot records for the morning of 12 November, times in UTC, as the audit search returned them. Work out the conversations, then answer.",
        caption: "CopilotInteraction · j.farrant@harbourline.example · 12 Nov 2026",
        columns: ["CreationTime", "AppHost", "ThreadId", "AccessedResources (Name)"],
        rows: [
          ["07:58:14", "Outlook", "19:Kc4v…Pm8R", "Repair-Estimate-HL-51120.pdf"],
          ["08:06:39", "BizChat", "19:Ty1q…Wn3H", "Motor-Policy-Wording-2026.pdf"],
          ["08:11:02", "Outlook", "19:Kc4v…Pm8R", "(empty)"],
          ["08:19:45", "Word", "19:Hs8d…Zb6L", "Template-Repair-Authorisation.docx"],
          ["08:27:30", "BizChat", "19:Ty1q…Wn3H", "Claim-HL-51120-notes.docx"],
          ["08:33:12", "Teams", "19:Ns5g…Qe2J", "(empty)"],
          ["08:44:58", "BizChat", "19:Ty1q…Wn3H", "Garage-Approved-List.xlsx"],
        ],
        questions: [
          { id: "w1", q: "How many separate conversations does Jude's morning hold?", hint: "Count distinct ThreadId values, not rows.", answer: ["4"], why: "Four ThreadIds: Kc4v, Ty1q, Hs8d and Ns5g. Seven records, four conversations." },
          { id: "w2", q: "Copilot read Motor-Policy-Wording-2026.pdf in one conversation. How many files did Copilot read in that conversation in all, counting that one?", hint: "Find every row with that row's ThreadId.", answer: ["3"], why: "Thread Ty1q read the policy wording at 08:06, the claim notes at 08:27 and the garage list at 08:44. The rows between them belong to other conversations." },
          { id: "w3", q: "How many of the morning's records show Copilot answering without reading any file?", hint: "Look for an empty resource list.", answer: ["2"], why: "08:11 in Outlook and 08:33 in Teams read nothing. That is ordinary, not a gap in the log." },
        ],
        fieldNote: "In Sentinel, read ThreadId from LLMEventData in the CopilotActivity table, mv-expand LLMEventData.AccessedResources and summarize make_set of resource names by ThreadId. In Purview Audit, export to CSV and sort on the ThreadId inside AuditData.",
      },
    ],
  },
};

import type { RoomExperience } from "./types";

// "Operation Need to Know" for the "ai-unauthorized-data-access" room.
// Script: docs/campaign/119-ai-unauthorized-data-access.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Mirefield Council and its AI assistant, as in the readings and graded tasks.
// The readings name no lead, so the handler is Rhiannon Dalby, Information Security Lead at the council.
// Signature mechanic: Trace the Answer to Its Sources, a portal lab that walks one assistant answer back
// to the files it was built from (the AccessedResources list), translates each label ID, finds the site
// each file lives on and checks the asker's own route into that site.
// Game mix: portal + deduce + codebreak, plus reader x3, queue, trace and worksheet (field work).
// Lab data differs from the graded tasks:
// - q1, la1: the portal follows Ffion Grieve (Libraries) on 15 October to a standards complaint on
//   Members-Standards; the record reader is Declan Forsyth (Elections) in Outlook on 13 October with a
//   hardship file on Revenues-Benefits. No lab uses Tomasz Wrobel, Adult Social Care or Planning, and no
//   lab asks about prompt text or the conversation field (both appear in passing as data and notes).
// - m1, ac3: the deduce sorts five other night and day records (Elections, Licensing, Emergency Duty,
//   Revenues, Waste), where single odd checks are explained by rota facts; the culprit has three odd
//   checks in daytime.
// - ac1, ac2, ac4: the queue drills four alerts that are not the graded shapes: a bulk direct download
//   by script (escalate), a blank department attribute (rule misfire), an approved internal audit and a
//   Legal officer in the Elections-Office owner group reading one file (both authorized). The read-blocked signal of ac4 has its own reader on a Highways pilot policy in early
//   October, with its own policy name, plus an item with no label ID on a labeled site.
// - f1: the trace starts from a named file and looks for its direct open, with a same-name decoy and an
//   earlier office open (Cerys Fanshawe, Communications, 16 October). f1 starts from the address and
//   picks among the assistant's identifiers.
// - r3, q2, o1: the worksheet is Ffion's case log as dated data, where the direct opens continue after
//   the discovery limit and stop only after access changes. No HR or pay bands data, and no lab asks for
//   a control choice or the order.
// - q3: the retrieval-log reader shows other users on 20 October; the graded log is Gareth Pugh's test.

const LABEL_OFFICIAL = "a47d09e2-15bc-4c63-8e9a-0f3b6d2c7e11";
const LABEL_SENSITIVE = "3e8b1c40-6a2d-4f17-9b05-c7d2e4a1f890";
const SP = "https://mirefieldcouncil.sharepoint.com/sites";

export const AI_UNAUTHORIZED_DATA_ACCESS: RoomExperience = {
  roomId: "ai-unauthorized-data-access",
  codename: "Operation Need to Know",
  theme: "needtoknow",
  handler: { name: "Rhiannon Dalby", role: "Information Security Lead, Mirefield Council" },
  briefing: [
    "Mirefield Council. Since September every member of staff can ask the new AI assistant a question.",
    "The assistant answers from the council's own files, and years of loose sharing have left many doors open.",
    "This month its answers started to quote files their askers were never meant to read.",
    "Rhiannon Dalby needs an analyst who can trace an answer back to its files and say who really asked.",
  ],
  mission: "Trace an assistant answer back to the files it used, read the audit record, sort a permission gap from a borrowed account and a blocked read, follow a file from the assistant to a direct open, and check that a fix changed access.",
  estimate: "~50 min",
  look: { primary: "#a5f3fc", secondary: "#f0abfc", warn: "#fb7185" },
  scene: "facilityneedtoknow",
  layout: "facility",
  stations: [
    {
      id: "sources",
      label: "Where the Answer Came From",
      topic: "How the assistant reads with the asker's permissions · the CopilotInteraction record · AccessedResources · what the record leaves out",
      tagline: "Every answer has a source list",
      building: "archive",
      taskIds: ["aidat-r1", "aidat-q1", "aidat-la1"],
    },
    {
      id: "sorting",
      label: "Who Was Asking",
      topic: "Sensitivity label IDs · Status and PolicyDetails · origin, time, breadth and pace · the four verdicts",
      tagline: "Same list, different stories",
      building: "office",
      taskIds: ["aidat-r2", "aidat-m1", "aidat-ac1", "aidat-ac2"],
    },
    {
      id: "night",
      label: "The Night Session",
      topic: "A possible stolen account · pivoting from the assistant to a direct FileAccessed record",
      tagline: "From an answer to an open file",
      building: "emergency",
      taskIds: ["aidat-ac3", "aidat-f1"],
    },
    {
      id: "gap",
      label: "Closing the Gap",
      topic: "Access controls and discovery controls · the order of a case · retrieval filters in home-built assistants",
      tagline: "Hidden is not locked",
      building: "control",
      taskIds: ["aidat-r3", "aidat-ac4", "aidat-q2", "aidat-o1", "aidat-q3"],
      boss: true,
    },
  ],
  personas: {
    "aidat-q1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Tell me what the assistant can and cannot reach on his behalf." },
    "aidat-la1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Here is the record from the lunch story. Read it before anyone draws a conclusion." },
    "aidat-m1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Five observations from this week's alerts. Say what each one tells you." },
    "aidat-ac1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "The rule fired this afternoon. Work it through before you call it." },
    "aidat-ac2": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Six files in an hour. I want your verdict and your reasons." },
    "aidat-ac3": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "This one came in overnight. Decide what happens next." },
    "aidat-f1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Incident response is waiting on one identifier." },
    "aidat-ac4": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "A parks officer's record reached an HR site. Your call." },
    "aidat-q2": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "HR wants a real answer, not a quick one." },
    "aidat-o1": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "Put the case in the order you would really work it." },
    "aidat-q3": { name: "Rhiannon Dalby", role: "Information Security Lead", line: "The digital team sent a test log. What does it tell us?" },
  },
  briefings: {
    // ── Reading 1: the assistant and its record ──
    "aidat-r1": [
      {
        kind: "portal",
        skin: "entra",
        title: "Trace the Answer to Its Sources",
        teaches: "Walking one assistant answer back to the files it used: find the CopilotInteraction record, open its AccessedResources, translate the label ID, find the site and check how the asker reaches it. It practices the first reading. On the job this is the first hour of every oversharing report.",
        hints: [
          "Start in the audit search and pick the assistant's own record, not SharePoint's. The time of the screenshot narrows it to one chat.",
          "The resource list shows a site for each file. Compare each site with the asker's team, then look at the groups on the site that is not hers.",
        ],
        primer: {
          title: "From an answer to its files",
          points: [
            "Start from the record's `UserId`: the files on the list are judged against that account.",
            "Each chat writes a **CopilotInteraction** record to the unified audit log. Its **AccessedResources** list names every file the assistant read for that answer, with the file's **SiteUrl** and **SensitivityLabelId**.",
            "The label is stored as an ID. Translate it with the council's label list before you judge the file.",
            "A file that looks out of place raises one question: how does this person reach that site? Look at the site's groups, including the built-in group that holds every internal account.",
          ],
          example: {
            label: "Worked example (another council)",
            lines: [
              "Answer quoted a grant decision. Record lists `Grants-Panel/Decision-0388.docx`, label ID of the top tier.",
              "The asker works in Parks. Grants-Panel Visitors: the all-staff group. The asker reached it through that group, not through a team.",
            ],
          },
        },
        prompt: "Thursday 15 October, 10:08. Ffion Grieve, a library assistant, forwards a screenshot: she asked the assistant about winter opening hours and its answer mentioned a councillor's standards complaint. Rhiannon wants the answer traced back to its files, and each file checked against Ffion's route to it.",
        product: "Admin center",
        resource: "mirefield.example",
        tenant: "mirefield.example",
        home: "home",
        menu: [
          { items: [{ id: "home", label: "Home" }] },
          { group: "Solutions", items: [{ id: "audit", label: "Audit" }, { id: "ediscovery", label: "eDiscovery" }, { id: "dlp", label: "Data loss prevention" }] },
          { group: "Information protection", items: [{ id: "labels", label: "Sensitivity labels" }] },
          { group: "SharePoint", items: [{ id: "sites", label: "Active sites" }] },
        ],
        pages: {
          home: { heading: "Home", tiles: [{ label: "Assistant licenses", value: "2,140" }, { label: "Audit retention", value: "180 days" }], note: "Tenant overview. Nothing here is about one person." },
          audit: {
            heading: "Audit search",
            filters: ["Date: 15 Oct 2026", "Users: f.grieve@mirefield.example", "Record types: All"],
            note: "Results, newest first. Times are UTC.",
            table: {
              columns: ["Date (UTC)", "IP address", "User", "Record type", "Activity", "Item"],
              rows: [
                { id: "a2", record: "ci-1006", cells: ["2026-10-15 10:06:13", "203.0.113.18", "f.grieve@mirefield.example", "CopilotInteraction", "Interacted with Copilot", "Teams"] },
                { id: "a1", cells: ["2026-10-15 09:58:41", "203.0.113.18", "f.grieve@mirefield.example", "SharePointFileOperation", "FileAccessed", "Library-Opening-Hours-Winter.docx"] },
                { id: "a3", cells: ["2026-10-15 09:31:02", "203.0.113.18", "f.grieve@mirefield.example", "CopilotInteraction", "Interacted with Copilot", "Teams"] },
              ],
            },
          },
          ediscovery: { heading: "eDiscovery", note: "Reading the words of a chat needs a case and an authorized search. The audit record itself has no prompt or answer text." },
          dlp: { heading: "Data loss prevention", note: "Policies for mail, sites and the assistant's location. Nothing here tells you which files one answer used." },
          labels: {
            heading: "Sensitivity labels",
            note: "Audit records store the Label ID, not the name.",
            table: {
              columns: ["Name", "Label ID", "Priority", "Encryption"],
              rows: [
                { id: "lb1", cells: ["Official", LABEL_OFFICIAL, "0", "Off"] },
                { id: "lb2", cells: ["Official-Sensitive", LABEL_SENSITIVE, "1 (top tier)", "Off"] },
              ],
            },
          },
          sites: {
            heading: "Active sites",
            table: {
              columns: ["Site", "Owner group", "Site label", "Files"],
              rows: [
                { id: "s-elections", cells: ["Elections-Office", "Elections-Office Owners", "Official-Sensitive", "1,206"] },
                { id: "s-libraries", record: "site-libraries", cells: ["Libraries-Services", "Libraries-Services Owners", "Official", "3,480"] },
                { id: "s-standards", record: "site-standards", cells: ["Members-Standards", "Members-Standards Owners", "Official-Sensitive", "412"] },
                { id: "s-revenues", cells: ["Revenues-Benefits", "Revenues-Benefits Owners", "Official-Sensitive", "9,935"] },
              ],
            },
          },
        },
        records: {
          "ci-1006": {
            id: "ci-1006",
            title: "CopilotInteraction · f.grieve@mirefield.example · 10:06:13",
            actions: [{ id: "basic", label: "Basic info" }, { id: "resources", label: "AccessedResources" }, { id: "messages", label: "Messages" }],
            facts: [
              ["CreationTime", "2026-10-15T10:06:13"],
              ["Operation", "CopilotInteraction"],
              ["UserId", "f.grieve@mirefield.example"],
              ["ClientIP", "203.0.113.18"],
              ["ClientRegion", "GB"],
              ["AppHost", "Teams"],
              ["ThreadId", "19:Rk7nWd2QsVb5Lc8tHy1mXe4pGa9jUz3F@thread.v2"],
            ],
            panes: {
              resources: [
                ["Resource 1", `Library-Opening-Hours-Winter.docx · ${SP}/Libraries-Services · label ${LABEL_OFFICIAL} · Read`],
                ["Resource 2", `Standards-Complaint-Review-0917.docx · ${SP}/Members-Standards · label ${LABEL_SENSITIVE} · Read`],
                ["Resource 3", `Branch-Staffing-Saturdays.xlsx · ${SP}/Libraries-Services · label ${LABEL_OFFICIAL} · Read`],
              ],
              messages: [
                ["Message", "Id 1792058773118 · isPrompt true"],
                ["Message", "Id 1792058774905 · isPrompt false"],
              ],
            },
          },
          "site-libraries": {
            id: "site-libraries",
            title: "Libraries-Services",
            actions: [{ id: "basic", label: "General" }, { id: "libmembers", label: "Membership" }],
            facts: [["URL", `${SP}/Libraries-Services`], ["Owner group", "Libraries-Services Owners"], ["Site label", "Official"]],
            panes: { libmembers: [["Owners", "Libraries-Services Owners: 3 people"], ["Members", "Libraries-Services Members: 41 people, includes f.grieve"], ["Visitors", "None"]] },
          },
          "site-standards": {
            id: "site-standards",
            title: "Members-Standards",
            actions: [{ id: "basic", label: "General" }, { id: "membership", label: "Membership" }, { id: "review", label: "Request review" }],
            facts: [["URL", `${SP}/Members-Standards`], ["Owner group", "Members-Standards Owners"], ["Site label", "Official-Sensitive"]],
            panes: {
              membership: [
                ["Owners", "Members-Standards Owners: the Monitoring Officer and 3 deputies"],
                ["Members", "Members-Standards Members: 9 people, the Standards team"],
                ["Visitors", "Everyone except external users (Read)"],
                ["f.grieve@mirefield.example", "In neither named group"],
              ],
              review: [
                ["Request to", "Members-Standards Owners; SharePoint administrator"],
                ["Item", "Standards-Complaint-Review-0917.docx"],
                ["Reached through", "Visitors: Everyone except external users"],
                ["Question for the owner", "Should library staff be able to read this site?"],
              ],
            },
          },
        },
        steps: [
          { id: "audit", ask: "Open the audit search for Ffion's activity.", hint: "Under Solutions in the menu.", target: "menu:audit", why: "Every assistant chat writes a CopilotInteraction record to the unified audit log, next to SharePoint's own records." },
          { id: "record", ask: "Open the record of the chat that produced the answer in her screenshot.", hint: "An assistant record, close to the time she sent the screenshot.", target: "row:a2", why: "10:06:13, two minutes before the screenshot, and an assistant record. The 09:31 chat is an earlier conversation with its own ThreadId." },
          { id: "resources", ask: "See which files the assistant read for that answer.", hint: "One of the record's tabs holds the list.", target: "action:resources", why: "AccessedResources lists every file the assistant read for this answer. Two sit on Libraries-Services, her own team's site. One sits on Members-Standards." },
          { id: "labels", ask: "The complaint file carries a label ID. Find out which label that is.", hint: "The council's label list lives under Information protection.", target: "menu:labels", why: "3e8b1c40… is Official-Sensitive, the top tier. The label tells you how sensitive the file is, not who can open it." },
          { id: "sites", ask: "Now find the site the complaint file came from.", hint: "The SharePoint section lists the sites.", target: "menu:sites", why: "Active sites shows each site with the group that owns it." },
          { id: "site", ask: "Open the site the complaint file lives on.", hint: "Match the site name from the resource list.", target: "row:s-standards", why: "Members-Standards belongs to the Standards team. Ffion has never opened it." },
          { id: "membership", ask: "Find out how Ffion can read this site at all.", hint: "Look at who is in each group on the site.", target: "action:membership", why: "She is in neither named group. Visitors is Everyone except external users, the built-in group that holds every internal account." },
          { id: "review", ask: "Hand the finding to the people who decide access.", hint: "The site record has a tab for it.", target: "action:review", why: "Whether library staff should read the site is the owner's question, not yours. The request names the file, the site and the group that let her in." },
        ],
        traps: {
          "row:a1": "That is SharePoint's own FileAccessed record: Ffion opened the winter hours file herself. The assistant's reads are in its own CopilotInteraction records.",
          "row:a3": "09:31 is an earlier, separate chat, well before the screenshot.",
          "row:s-libraries": "Libraries-Services is Ffion's own team's site, where the two ordinary files came from. The odd file lives elsewhere.",
          "action:review": "Not yet. A review request has to name the file, the site and the group that gave her access. Finish the trace first.",
        },
        lesson: "An assistant answer is only as private as the files behind it. The record lists those files; the label list says how sensitive each one is; the site's groups say how the asker reached it. Then the owner decides whether that route should exist.",
        fieldNote: "In the Purview audit search these are CopilotInteraction records (RecordType 261). In Microsoft Sentinel the same records arrive through the Microsoft Copilot connector, in the CopilotActivity table. Site groups live in the SharePoint admin center, under the site's Membership.",
      },
      {
        kind: "reader",
        title: "Read One Assistant Record",
        teaches: "Reading a CopilotInteraction record field by field: whose account the reads ran under, where the user was, which application hosted the chat, and each AccessedResources entry with its site and label ID. It practices the record section of the first reading. On the job this is how every assistant alert starts.",
        hints: [
          "The account sits near the top, outside CopilotEventData. Region and address sit beside it.",
          "Each AccessedResources entry is one line here. Read its SiteUrl for the site and compare its label ID with the label list in the primer.",
        ],
        primer: {
          title: "The fields to read first",
          points: [
            "`UserId`: the account. The assistant's reads run under it. `ClientIP` and `ClientRegion`: where the user was. `CreationTime`: UTC.",
            "`CopilotEventData.AppHost`: the application that hosted the chat. `ThreadId`: one value per conversation.",
            "`AccessedResources`: one entry per file, with `ID`, `Name`, `SiteUrl`, `SensitivityLabelId`, `Action` and `listItemUniqueId`.",
            "Mirefield labels: Official is `a47d09e2-…`, Official-Sensitive (top tier) is `3e8b1c40-…`.",
          ],
          example: {
            label: "Worked example (one entry from another council)",
            lines: [
              "`{ \"Action\": \"Read\", \"Name\": \"Fleet-Fuel-Card-List.xlsx\", \"SiteUrl\": \".../sites/Fleet-Ops/...\" }`",
              "One file, read for the answer, on the Fleet-Ops site. No label ID on this entry.",
            ],
          },
        },
        prompt: "Rhiannon pulls a record from Monday afternoon: Declan Forsyth, an elections officer, used the assistant in Outlook. Read it the way you will read every assistant record in this room, then answer each objective from the record itself.",
        source: "Unified audit log · CopilotInteraction · 13 Oct 2026 (UTC)",
        header: ["{"],
        lines: [
          '  "CreationTime": "2026-10-13T15:22:09",',
          '  "Id": "5c0e8a3f-2b71-4d96-a4e8-7f1d3b9c0e62",',
          '  "Operation": "CopilotInteraction",',
          '  "RecordType": 261,',
          '  "Workload": "Copilot",',
          '  "UserId": "d.forsyth@mirefield.example",',
          '  "ClientIP": "203.0.113.18",',
          '  "ClientRegion": "GB",',
          '  "CopilotEventData": {',
          '    "AppHost": "Outlook",',
          '    "ThreadId": "19:Np4xRe8KwTd1Gm6sHc3vYb7qLa0jZf2E@thread.v2",',
          '    "Messages": [ { "Id": "1791904928004", "isPrompt": true }, { "Id": "1791904929517", "isPrompt": false } ],',
          '    "AccessedResources": [',
          `      { "Action": "Read", "Name": "Polling-Station-Locations-2026.xlsx", "SensitivityLabelId": "${LABEL_OFFICIAL}", "SiteUrl": "${SP}/Elections-Office/Shared%20Documents/Polling-Station-Locations-2026.xlsx", "Type": "xlsx", "ID": "4e7a1c93-0d52-4b8f-a6e1-9c3d5b2f7a08", "listItemUniqueId": "4e7a1c93-0d52-4b8f-a6e1-9c3d5b2f7a08" },`,
          `      { "Action": "Read", "Name": "Postal-Vote-Returns-Ward-Summary.xlsx", "SensitivityLabelId": "${LABEL_OFFICIAL}", "SiteUrl": "${SP}/Elections-Office/Shared%20Documents/Postal-Vote-Returns-Ward-Summary.xlsx", "Type": "xlsx", "ID": "b25f8d06-7e13-4a9c-81d4-3c6e0f9a2b57", "listItemUniqueId": "b25f8d06-7e13-4a9c-81d4-3c6e0f9a2b57" },`,
          `      { "Action": "Read", "Name": "Hardship-Fund-Decisions-Q3.xlsx", "SensitivityLabelId": "${LABEL_SENSITIVE}", "SiteUrl": "${SP}/Revenues-Benefits/Shared%20Documents/Hardship/Hardship-Fund-Decisions-Q3.xlsx", "Type": "xlsx", "ID": "93c4e7a1-5b28-4f60-ad19-6e2b0c8f4d73", "listItemUniqueId": "93c4e7a1-5b28-4f60-ad19-6e2b0c8f4d73" }`,
          "    ]",
          "  }",
        ],
        notes: {
          0: "CreationTime: when the chat turn happened, in UTC. It says nothing about who.",
          2: "Operation: CopilotInteraction, the assistant's record type.",
          7: "ClientRegion: the region the user was in. GB matches Mirefield.",
          11: "Messages: message identifiers.",
          13: "An Elections-Office file with the Official label: Declan's own team, ordinary work.",
          14: "Another Elections-Office file, Official label. Ordinary work.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [5], task: "Whose permissions did the assistant read these files with? Tap the line.", hint: "Look for the account, near the top.", why: "UserId. The assistant has no rights of its own: every read in this record ran under Declan's account." },
          { id: "o2", type: "value", answer: ["Outlook"], task: "Type the application that hosted this chat.", hint: "A field inside CopilotEventData.", why: "AppHost names the application that hosted the chat." },
          { id: "o3", type: "count", answer: 3, match: "listItemUniqueId", task: "How many files did the assistant read for this answer?", hint: "Count the entries in the resource list.", why: "Three entries, three files. Each carries its own listItemUniqueId." },
          { id: "o4", type: "line", answer: [15], task: "Declan works in Elections. Tap the entry that needs a closer look.", hint: "Compare each entry's site with his team, and its label ID with the primer's list.", why: "Revenues-Benefits is not his team's site, and the label ID is Official-Sensitive. The next question is how an elections officer reaches that site." },
        ],
        lesson: "The record shows which shelves the assistant went to, for whom, from where and in which application. It does not show the words. Judge each entry by two facts together: whose site it is, and what its label ID says.",
        fieldNote: "In Microsoft Sentinel these records arrive through the Microsoft Copilot connector in the CopilotActivity table; the resource list sits in the record's CopilotEventData. Export to CSV flattens it into AuditData, so keep the JSON when you investigate.",
      },
    ],

    // ── Reading 2: sorting the accesses ──
    "aidat-r2": [
      {
        kind: "reader",
        title: "Read or Blocked?",
        teaches: "Reading the two extra properties an AccessedResources entry can carry, Status and PolicyDetails, and telling a file the assistant used from one a policy kept out of its hands. It also shows an item on a labeled site with no label of its own. It practices the label section of the second reading.",
        hints: [
          "Two of the entries look alike. Read to the end of each line: one carries two properties the others do not.",
          "The Highways-Complaints site carries a label. Check whether the entry from that site carries one of its own.",
        ],
        primer: {
          title: "Two extra properties",
          points: [
            "`PolicyDetails` appears on an entry when a policy stepped in on the assistant's access to that resource. It names the policy.",
            "`Status` says whether the action on that resource worked. Read the two together.",
            "An entry can have no `SensitivityLabelId` at all, even on a site that carries a label.",
          ],
          example: {
            label: "Worked example (another council)",
            lines: [
              "`{ \"Name\": \"Bid-Scores.xlsx\", \"Status\": \"failure\", \"PolicyDetails\": { \"PolicyName\": \"Exclude Commercial\" } }`",
              "A policy stepped in and the action did not work: the assistant never had this file's content.",
            ],
          },
        },
        prompt: "On 1 October Mirefield piloted a data loss prevention (DLP) policy for the assistant on the Highways team only. Rhiannon pulls one record from the pilot week: Gwilym Pritchard, a highways officer. Read each entry to the end, then answer from the record.",
        source: "Unified audit log · CopilotInteraction · g.pritchard@mirefield.example · 2 Oct 2026 10:41:52 UTC",
        header: ['"CopilotEventData.AccessedResources": ['],
        lines: [
          `  { "Action": "Read", "Name": "Gritting-Routes-Winter-2026.docx", "SensitivityLabelId": "${LABEL_OFFICIAL}", "SiteUrl": "${SP}/Highways-Network/Shared%20Documents/Gritting-Routes-Winter-2026.docx", "Type": "docx", "ID": "71d9b3e4-0a6c-4f25-9e83-2b4f7c1d0a96", "listItemUniqueId": "71d9b3e4-0a6c-4f25-9e83-2b4f7c1d0a96" },`,
          `  { "Action": "Read", "Name": "Road-Injury-Claims-Settlements-2026.xlsx", "SensitivityLabelId": "${LABEL_SENSITIVE}", "SiteUrl": "${SP}/Insurance-Claims/Shared%20Documents/Road-Injury-Claims-Settlements-2026.xlsx", "Type": "xlsx", "ID": "c8a2f05d-6e91-4b37-a4d2-0f7e3b9c1e48", "listItemUniqueId": "c8a2f05d-6e91-4b37-a4d2-0f7e3b9c1e48", "Status": "failure", "PolicyDetails": { "PolicyId": "9f3c6a1e-d250-4b87-b4e3-6a0c2f8d7b15", "PolicyName": "Highways pilot - assistant - top tier" } },`,
          `  { "Action": "Read", "Name": "Pothole-Complaints-Log-September.xlsx", "SiteUrl": "${SP}/Highways-Complaints/Shared%20Documents/Pothole-Complaints-Log-September.xlsx", "Type": "xlsx", "ID": "2e6b0d8f-9c47-4a13-b5e1-7d3a6f0c9b24", "listItemUniqueId": "2e6b0d8f-9c47-4a13-b5e1-7d3a6f0c9b24" }`,
        ],
        notes: {
          0: "A Highways-Network file with the Official label, read for the answer. Gwilym's own team, ordinary work.",
          2: "Highways-Complaints · site label Official-Sensitive · owner group Highways Managers (Gwilym's department). This entry has no label ID.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [1], task: "Tap the entry whose content the assistant never had.", hint: "Read each line to its very end.", why: "PolicyDetails names the pilot policy, and the action did not work. The assistant could list the file but not use what is in it." },
          { id: "o2", type: "value", answer: ["failure"], task: "Type the Status value on that entry.", hint: "The property sits after listItemUniqueId.", why: "That value is what turns a scary file name into a non-event: the read did not happen." },
          { id: "o3", type: "line", answer: [2], task: "Tap the entry that carries no label ID of its own.", hint: "Look for the line without SensitivityLabelId.", why: "No label ID on the entry, though its site carries Official-Sensitive. The site's owner group is Highways Managers, Gwilym's own department." },
          { id: "o4", type: "count", answer: 2, match: "^(?!.*failure).*listItemUniqueId", task: "How many of these files did the assistant really use?", hint: "Leave out any entry where the action did not work.", why: "Two. The settlements file is listed, but the policy kept its content away from the answer." },
        ],
        lesson: "Read every entry to its last property. A failed status with a policy beside it means the assistant never had the content; a missing label ID means nothing on its own. Both change what an alert means.",
        fieldNote: "In the audit JSON these sit inside each AccessedResources entry. In a SIEM they arrive nested in CopilotEventData, so expand the list before you filter on them.",
      },
      {
        kind: "deduce",
        title: "Whose Hands Are on the Account?",
        teaches: "Using four checks together (origin, time, breadth and pace) to judge whether an assistant user is the account's owner, and learning that one odd check alone is a question, not a verdict. It practices the second reading's table on five other records. On the job it decides between a permission ticket and incident response.",
        hints: [
          "Each clue explains away some odd-looking records. Strike out each person whose odd check now has an ordinary reason.",
          "Look for the record where every column disagrees with its owner's normal pattern and no rota or manager explains any of it.",
        ],
        primer: {
          title: "Four checks, read together",
          points: [
            "**Origin**: the usual address and region, or a new one?",
            "**Time**: inside the person's own working pattern, whatever that is?",
            "**Breadth**: one theme, or many unrelated departments?",
            "**Pace**: a few questions, or many conversations close together?",
            "No single column decides. A night-shift worker at 02:00 is normal; a traveler has a new region. Weigh the four together.",
          ],
          example: {
            label: "Worked example (another council)",
            lines: [
              "A planner at 23:00 from home, two chats on one application: one odd check, explained by a deadline.",
              "A buyer on contracts in office hours from the usual address, but on a new phone: one odd check, explained by a replacement handset.",
            ],
          },
        },
        prompt: "Rhiannon's overnight review flags five assistant users. One of them may not be the person behind the account. Strike out the ones the clues explain, then name the one to hand to incident response.",
        nameColumn: "Account",
        columns: ["Origin", "Time", "Breadth", "Pace"],
        suspects: [
          { id: "d1", name: "Declan Forsyth (Elections)", cells: ["Home broadband, GB", "22:40, works 09:00 to 17:00", "Elections and Legal", "3 chats"] },
          { id: "d2", name: "Bethan Lloyd (Licensing)", cells: ["New address, region IE", "11:15, within hours", "One theme: licensing", "2 chats"] },
          { id: "d3", name: "Kwame Mensforth (Emergency Duty)", cells: ["Office address, GB", "02:30", "One theme: child placements", "2 chats"] },
          { id: "d4", name: "Zainab Yusuf (Revenues)", cells: ["Office address, GB", "10:20, within hours", "One theme: council tax", "14 chats in the hour"] },
          { id: "d5", name: "Radek Kowalik (Waste)", cells: ["New address, region PT", "13:10, works 07:00 to 15:30", "HR, Legal and ICT files", "17 chats in the hour"] },
        ],
        clues: [
          "The duty rota shows Kwame on the emergency night team all week.",
          "Bethan is at a licensing conference in Dublin, booked through HR. Zainab's team is running the annual council tax billing this week.",
          "The election count is on Thursday. Declan's manager confirms late work from home on the count plan, with Legal.",
        ],
        culprit: "d5",
        why: "Radek Kowalik is the only one left with odd checks that nothing explains: a region he has never used, files from HR, Legal and ICT that have nothing to do with waste collection, and seventeen chats in one hour. His time of day looks normal, which is why time alone is a poor guide. Every other user's odd check has an ordinary reason: a night rota, a conference, a billing week, a count deadline.",
        fieldNote: "The origin check comes from ClientIP and ClientRegion in the record, the time from CreationTime against the person's pattern, breadth from the SiteUrl values across records, and pace from counting distinct ThreadId values in a window.",
      },
    ],

    // ── Drill before the graded triage ──
    "aidat-ac1": [
      {
        kind: "queue",
        title: "Four Alerts, Four Reasons",
        teaches: "Applying the room's verdicts to alerts from other rules and other causes: a script pulling files under a person's account, a rule fed bad directory data, an approved audit, and a read by a member of the group that owns the site. It practices the verdict list at the end of the second reading. On the job the label decides who acts next.",
        hints: [
          "Ask first whether the rule did what it says. If its input was wrong, the rule misfired, whatever the file was.",
          "If the rule worked, ask who is behind the account and whether anyone authorized the access. Verify with IT reaches the person who knows.",
        ],
        primer: {
          title: "The verdicts in this room",
          points: [
            "**True positive**: the rule caught real access by the account's owner that the site's sharing should never have allowed. The fix is a permission change.",
            "**Escalate**: the account may be in someone else's hands. It goes to incident response.",
            "**Benign true positive**: the rule caught real access, and someone with the authority to grant it did.",
            "**False positive**: the rule fired on something it was never meant to match.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: mailbox forwarding to an outside address. It fires on a shared mailbox whose forward was approved on a ticket: benign true positive.",
              "It fires because a test tenant's audit feed was pointed at production by mistake: false positive.",
            ],
          },
        },
        prompt: "Friday 16 October. Four alerts wait in Mirefield's queue. Open each one, read the fields, use Verify with IT where it helps, and close or escalate it the way Rhiannon would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "tp", label: "True positive: permission fix", tone: "close" },
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, tune the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "q1", time: "03:12", severity: "High", rule: "Bulk direct downloads of Official-Sensitive files", entity: "a.penhaligon (Trading Standards Officer)",
            fields: [
              { k: "Operation", v: "FileDownloaded" },
              { k: "Files in the burst", v: "46" },
              { k: "Sites", v: "Trading-Standards, Legal-Prosecutions, Members-Services" },
              { k: "ClientIP", v: "198.51.100.203 (hosting provider)" },
              { k: "UserAgent", v: "python-requests/2.32.3" },
              { k: "Usual pattern", v: "08:00 to 16:00, office address, browser" },
            ],
            context: "Alun Penhaligon has never run a script against SharePoint. No assistant records were written for the account tonight.",
            verify: { result: "unverified", message: "Trading Standards manager: Alun is on leave until Monday and does not use scripts. Nobody knows of any job running under his account." },
            answer: "esc",
            why: "Every check is out of line: a hosting address, a script's user agent, three departments, a burst of 46 files at 03:12, and an owner on leave who knows nothing of it. Someone else may hold this account: incident response first, permissions afterwards.",
          },
          {
            id: "q2", time: "10:05", severity: "Medium", rule: "Copilot read of Official-Sensitive outside the user's department", entity: "i.wyndham (Revenues Assistant)",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "Resource site", v: "Revenues-Benefits" },
              { k: "SensitivityLabelId", v: `${LABEL_SENSITIVE} (Official-Sensitive)` },
              { k: "User's department attribute", v: "(blank)" },
              { k: "Revenues-Benefits Members", v: "includes i.wyndham since 12 Oct" },
            ],
            context: "The rule compares the resource's site with the user's department attribute from the directory. Idris Wyndham joined Revenues on 12 October; HR has not yet filled in his department. The blank attribute alone is what made the rule fire.",
            answer: "fp",
            why: "The rule misfired: with a blank department every site looks outside the user's department. Idris read his own team's site. Ask HR to fill the attribute, and make the rule skip users whose department is blank.",
          },
          {
            id: "q3", time: "13:40", severity: "Medium", rule: "Copilot read of Official-Sensitive outside the user's department", entity: "m.steele (Internal Auditor)",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "Resource site", v: "Revenues-Benefits" },
              { k: "Resource", v: "Hardship-Payments-Sample-Q2.xlsx" },
              { k: "SensitivityLabelId", v: `${LABEL_SENSITIVE} (Official-Sensitive)` },
              { k: "ClientIP", v: "203.0.113.18 (office)" },
              { k: "ClientRegion", v: "GB" },
            ],
            context: "Morwenna Steele is in Internal Audit, not Revenues. Internal Audit runs a program of service audits through the year.",
            verify: { result: "confirmed", message: "Head of Revenues: audit IA-2026-07 on hardship payments is under way, and read access to the site was granted to Morwenna for October." },
            answer: "btp",
            why: "The rule worked: a real read of top-tier content from outside Revenues. The access is authorized for this audit, so it is a benign true positive. Note the audit reference on the alert; the rule stays as it is.",
          },
          {
            id: "q4", time: "15:55", severity: "Medium", rule: "Copilot read of Official-Sensitive outside the user's department", entity: "t.leith (Senior Lawyer)",
            fields: [
              { k: "Operation", v: "CopilotInteraction" },
              { k: "Resource site", v: "Elections-Office" },
              { k: "Resource", v: "Count-Venue-Security-Plan.docx" },
              { k: "SensitivityLabelId", v: `${LABEL_SENSITIVE} (Official-Sensitive)` },
              { k: "User's department attribute", v: "Legal" },
              { k: "Elections-Office Owners", v: "includes t.leith (Deputy Returning Officer)" },
              { k: "ClientIP", v: "203.0.113.18 (office)" },
            ],
            context: "Teodora Leith works in Legal and is also the Deputy Returning Officer for Thursday's count.",
            answer: "btp",
            why: "The rule worked: the site is outside her department and the file is top tier. But she is in the group that owns the site, so the read is authorized. Benign true positive: note her role on the alert.",
          },
        ],
        fieldNote: "In Sentinel the verdict is the incident's Classification: True positive, Benign positive or False positive. An escalation moves the incident to the incident response queue with its owner and severity changed.",
      },
    ],

    // ── Drill before the graded pivot ──
    "aidat-f1": [
      {
        kind: "trace",
        title: "From the Assistant to the Open File",
        teaches: "Pivoting from an assistant record to SharePoint's own FileAccessed records with the item's unique identifier and the address, not the file name. It practices the SharePoint record part of the second reading. On the job it tells incident response which files an intruder went on to open by hand.",
        hints: [
          "Start from the alert time and the unfamiliar address. In the resource list, carry the identifier forward, not the name.",
          "In the last table two things must match at once: the ListItemUniqueId and the address. A matching name alone proves nothing.",
        ],
        primer: {
          title: "One identifier across two records",
          points: [
            "The assistant record lists each file with its `listItemUniqueId`.",
            "When a person opens a file directly, SharePoint writes **FileAccessed** with `ClientIP`, `UserAgent` and `ListItemUniqueId`.",
            "The identifier is unique to one item. Two copies of a file share a name, never an identifier.",
          ],
          example: {
            label: "Worked example (made-up values)",
            lines: [
              "Assistant record: `Bid-Scores.xlsx`, id `aa11…`.",
              "FileAccessed: `Bid-Scores.xlsx`, id `bb22…`: a different copy. FileAccessed: id `aa11…` from the same address: the pivot.",
            ],
          },
        },
        prompt: "Incident response has taken over Cerys Fanshawe's account after an overnight alert. Their first worry is the file of councillors' home addresses. Follow it from the assistant record to any direct open from the night's address.",
        lead: "c.fanshawe@mirefield.example, assistant activity from 198.51.100.140 on 16 October around 01:50 UTC",
        steps: [
          {
            id: "s1",
            ask: "Open the assistant record the 01:50 alert fired on.",
            source: "Audit search · CopilotInteraction · c.fanshawe@mirefield.example",
            columns: ["CreationTime (UTC)", "ClientIP", "ClientRegion", "AppHost", "Resources"],
            rows: [
              ["2026-10-15 16:02:51", "203.0.113.18", "GB", "Word", "2"],
              ["2026-10-16 01:47:33", "198.51.100.140", "US", "BizChat", "4"],
              ["2026-10-16 01:50:19", "198.51.100.140", "US", "BizChat", "4"],
              ["2026-10-16 01:53:05", "198.51.100.140", "US", "BizChat", "6"],
            ],
            answer: 2,
            why: "01:50:19, from the unfamiliar address. The afternoon row is Cerys herself from the office.",
            learned: "Assistant record 01:50:19 from 198.51.100.140",
          },
          {
            id: "s2",
            ask: "Pick the entry for the councillors' home addresses, so you can carry its identifier forward.",
            source: "AccessedResources · record 2026-10-16 01:50:19",
            columns: ["Name", "Site", "Label", "listItemUniqueId"],
            rows: [
              ["Press-Release-Template.docx", "Communications", "Official", "b81f4c2e-6a07-4d93-8e15-0c7b9a3d2f64"],
              ["Councillor-Contact-Details-Public.xlsx", "Communications", "Official", "57e0a9d3-1b64-4f28-a7c0-9d2e6b4f8a13"],
              ["Councillor-Home-Addresses.xlsx", "Members-Services", "Official-Sensitive", "6d2a9f71-3c48-4e05-b9a2-8f1e4c7d0b36"],
              ["Remote-Desktop-Gateway-Guide.docx", "ICT-Network", "Official", "f0c3e6b9-8d21-4a57-b6f4-2e9a1d7c5b80"],
            ],
            answer: 2,
            why: "The home addresses file on Members-Services, top tier. The public contact list has a similar name but a different site and label.",
            learned: "Councillor-Home-Addresses.xlsx, id 6d2a9f71…",
          },
          {
            id: "s3",
            ask: "Was that same item opened directly from the night's address? Pick the row that proves it.",
            source: "SharePoint · FileAccessed · c.fanshawe@mirefield.example",
            columns: ["CreationTime (UTC)", "ClientIP", "UserAgent", "SourceFileName", "ListItemUniqueId"],
            rows: [
              ["2026-10-15 14:20:37", "203.0.113.18", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0", "Councillor-Home-Addresses.xlsx", "6d2a9f71-3c48-4e05-b9a2-8f1e4c7d0b36"],
              ["2026-10-16 01:58:12", "198.51.100.140", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", "Councillor-Home-Addresses.xlsx", "e40c7b28-5f19-4d6a-93b0-1a8e2c6f7d45"],
              ["2026-10-16 02:01:46", "198.51.100.140", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", "Councillor-Home-Addresses.xlsx", "6d2a9f71-3c48-4e05-b9a2-8f1e4c7d0b36"],
              ["2026-10-16 02:03:29", "198.51.100.140", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", "Remote-Desktop-Gateway-Guide.docx", "f0c3e6b9-8d21-4a57-b6f4-2e9a1d7c5b80"],
            ],
            answer: 2,
            why: "Same identifier and the night's address. The 15 October row is the same item, opened from the office in Cerys's working hours. The 01:58 row shares the name but not the identifier: it is an older copy on another site.",
            learned: "Opened directly at 02:01:46 from 198.51.100.140",
          },
        ],
        fieldNote: "In Sentinel's OfficeActivity table FileAccessed rows carry ClientIP, UserAgent and ListItemUniqueId. Join to the assistant's list on the identifier and filter on the address; never join on SourceFileName.",
      },
    ],

    // ── Reading 3: closing the gap ──
    "aidat-r3": [
      {
        kind: "worksheet",
        title: "Ffion's Case, Start to Finish",
        teaches: "Reading a closed case log to see what each control really changed: the discovery limit took the site out of the assistant's answers while direct opens went on, and only changes to access stopped them. It practices the access and discovery table of the third reading. On the job you check the hunt, not the ticket status.",
        hints: [
          "Read the Result column row by row and watch two numbers: assistant reads and direct opens by people outside the site's groups.",
          "Find the first row after which direct opens are zero, and read what the change on that row did to the site's groups.",
        ],
        primer: {
          title: "What a fix really changed",
          points: [
            "Some controls change **who can open** a site. Others change only **whether it turns up** in search and in assistant answers.",
            "A control that only hides content leaves direct opens working for everyone who already had access.",
            "Prove a fix with data: re-run the hunt and compare assistant reads and direct opens before and after.",
          ],
          example: {
            label: "Worked example (another council)",
            lines: [
              "A site hidden from search on Monday. Usage report on Wednesday: 0 assistant reads, 5 direct opens by non-members. Hidden, not locked.",
            ],
          },
        },
        prompt: "Rhiannon closed the Members-Standards case from the start of the room. Here is its log. Work out what each step changed, from the data.",
        caption: "Case log · Members-Standards oversharing · Mirefield Council (times UTC)",
        columns: ["Time (UTC)", "Case step", "Result"],
        rows: [
          ["15 Oct 10:20", "Opened f.grieve's 10:06 assistant record: 3 resources listed", "Standards-Complaint-Review-0917.docx on Members-Standards, label 3e8b1c40"],
          ["15 Oct 10:41", "Compared 203.0.113.18 and GB with her last 30 days; one ThreadId that morning", "Her usual address and region, shift hours, one conversation"],
          ["15 Oct 11:05", "Ticket to the Monitoring Officer and SharePoint admin: should library staff read Members-Standards?", "Reply: no"],
          ["15 Oct 14:30", "SharePoint admin turned on Restricted Content Discovery for Members-Standards", "Site no longer appears in search or assistant answers"],
          ["19 Oct 09:00", "Monitoring Officer pulled the site usage report since 15 Oct 14:30", "Assistant reads by non-owners 0 · direct opens by non-owners 3"],
          ["20 Oct 16:10", "Monitoring Officer deleted Everyone except external users from Visitors", "Owners and Members groups kept"],
          ["21 Oct 11:30", "SharePoint admin set restricted access control to grp-standards-team", "Old shared link tried by a non-member: access denied"],
          ["22 Oct 09:00", "Ran the FileAccessed and CopilotInteraction query again for non-owners, back to 1 July", "Assistant reads 0 · direct opens 0 · 6 other non-owners reached the site before 15 Oct"],
        ],
        questions: [
          { id: "w1", q: "After the discovery limit and before the owner's change, how many times did non-owners still open files on the site directly?", hint: "The owner's review row.", answer: ["3"], why: "Three. The site vanished from answers and search, but anyone with access could still open its files directly." },
          { id: "w2", q: "What happened when a non-member tried an old shared link after the 21 October change? Type the word the result ends with.", hint: "Read the result of the restricted access row.", answer: ["denied"], why: "Restricted access control limits the site to the named groups, even for people who hold an old link." },
          { id: "w3", q: "How many other non-owners does the look-back add to the case?", hint: "The last row.", answer: ["6"], why: "Six. Ffion was the one who noticed, not the only one who could read. Each of them is a follow-up for the owner." },
        ],
        fieldNote: "Restricted Content Discovery and restricted access control are both set per site in the SharePoint admin center. A site usage report or a re-run of the FileAccessed hunt in Sentinel is what proves the effect.",
      },
      {
        kind: "codebreak",
        title: "Name the Control",
        teaches: "Naming the controls and tools the third reading uses, from what each one does: the data loss prevention policy for the assistant, the discovery limit, the built-in all-staff group, home-built retrieval and the legal search tool. On the job these names go into tickets for the people who own the fix.",
        hints: [
          "Each clue describes what the thing does, not what it is called. Think of the reading's tables and of the first reading.",
          "Three of the answers are three-letter abbreviations. The other two are single words you have met in the room.",
        ],
        primer: {
          title: "The names that go in a ticket",
          points: [
            "Controls differ in what they change: who can open, what turns up in search and answers, or what the assistant may process.",
            "Home-built assistants work differently: an application searches an index and passes the best matches to the model.",
            "Tools differ too: the audit log shows activity, a separate authorized search shows words.",
          ],
          example: {
            label: "Worked example (another term)",
            lines: [
              "Clue: the log that records every interaction across Microsoft 365. Answer: UAL, the unified audit log.",
            ],
          },
        },
        prompt: "Rhiannon is writing the hand-over for the SharePoint administrator and the digital team. Name the term each line means.",
        tries: 6,
        rounds: [
          { id: "dlp", clue: "Three letters. A policy for the assistant's location that keeps the content of items with a chosen label out of its processing. The item may still be cited.", answer: "DLP", why: "Data loss prevention, set for the assistant's location in the compliance portal." },
          { id: "rcd", clue: "Three letters for the site setting that takes a site out of organization-wide search and the assistant's answers. People who could open its files still can.", answer: "RCD", why: "Restricted Content Discovery. It is meant as a pause while a review runs." },
          { id: "all", clue: "The first word of the built-in SharePoint group that silently holds every internal account.", answer: "EVERYONE", why: "Everyone except external users. A site shared with it is readable by all staff, and so by the assistant for all staff." },
          { id: "rag", clue: "Three letters. A home-built assistant searches an index of documents and hands the best matches to the model.", answer: "RAG", why: "Retrieval-augmented generation. No vendor enforces permissions here; the application must." },
          { id: "edisc", clue: "The legal search tool you need, with authorization, to read the words of a chat.", answer: "EDISCOVERY", why: "The audit record holds no prompt or answer text, only activity." },
        ],
        lesson: "Name each control by what it does, and the ticket reaches the person who owns that change.",
        fieldNote: "These names are what the SharePoint administrator, the compliance team and the developers search for in their own consoles. A ticket that names the right control gets the right owner.",
      },
      {
        kind: "reader",
        title: "Read a Retrieval Log",
        teaches: "Reading the retrieval log of a home-built assistant: for each query, the caller, the security filter applied and the documents returned, and spotting queries that ran with no caller filter. It practices the home-built assistant part of the third reading. On the job it is the log you ask developers for.",
        hints: [
          "Compare the caller's group with the owning group of every document returned on that line.",
          "A filter that is present limits results to the caller's groups. Look for lines where that column has nothing in it.",
        ],
        primer: {
          title: "Document-level access control",
          points: [
            "Each indexed document carries the groups allowed to read it.",
            "The application adds a **security filter** with the caller's groups to every query. Without it, the index answers as the application's own identity.",
            "A good retrieval log records, per query: the user, the filter applied, and the documents returned.",
          ],
          example: {
            label: "Worked example (another app)",
            lines: [
              "`11:02, j.doe, Fleet, group_ids/any(g:search.in(g, 'grp-fleet')), FLT-012 (Fleet)`",
              "Filter present, result inside the caller's group: the control worked on this query.",
            ],
          },
        },
        prompt: "The digital team sends a second test log from the policy assistant, from a morning of staff testing. Read it, then answer from the lines.",
        source: "Policy assistant · retrieval log · test environment · 20 Oct 2026 (UTC)",
        header: [
          "# index: policy-docs · every query runs as svc-policyassist-search",
          "time, user, caller group, security filter applied, documents returned (owning group)",
        ],
        lines: [
          "09:14:02, b.lloyd, Licensing, group_ids/any(g:search.in(g, 'grp-licensing')), POL-114 (All staff); LIC-031 (Licensing)",
          "09:21:45, f.grieve, Libraries, group_ids/any(g:search.in(g, 'grp-libraries')), POL-114 (All staff); POL-207 (All staff)",
          "09:37:18, z.yusuf, Revenues, (empty), REV-552 (Revenues); CEX-019 (Chief Executive Office); POL-114 (All staff)",
          "09:52:40, g.pritchard, Highways, group_ids/any(g:search.in(g, 'grp-highways')), HWY-208 (Highways)",
          "10:05:11, k.mensforth, Emergency Duty, (empty), EDT-771 (Emergency Duty); MEM-044 (Members-Standards)",
        ],
        notes: {
          0: "Filter present with the caller's group. Results: an all-staff policy and a Licensing document. The control worked.",
          1: "Filter present. Two all-staff policies. The control worked.",
          3: "Filter present. One Highways document. The control worked.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 2, match: "\\(empty\\)", task: "How many queries ran with no caller filter?", hint: "Read the filter column on every line.", why: "Two. On those, the index answered as the application, not as the person asking." },
          { id: "o2", type: "line", answer: [2, 4], task: "Tap a query that returned a document owned by a group the caller is not in.", hint: "Compare the caller group with each owning group in brackets.", why: "A Revenues user got a Chief Executive Office document, and an Emergency Duty user got a Members-Standards one. Both lines have no filter: the results are whatever the service identity can see." },
          { id: "o3", type: "value", answer: ["svc-policyassist-search"], task: "Type the identity every query runs as.", hint: "Read the lines above the column names.", why: "The index never sees the person. It sees this service identity, so the filter is the only thing standing for the caller." },
        ],
        lesson: "In a home-built assistant the application, not a vendor, enforces permissions. A retrieval with no filter returns whatever the application's identity can see, to whoever asked.",
        fieldNote: "With Azure AI Search the filter is an OData expression on a groups field, built from the caller's token for every query. Ask the developers to log it with the user and the document IDs, and alert on an empty one.",
      },
    ],
  },
};

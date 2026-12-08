import type { RoomExperience } from "./types";

// "Operation Off the Books" for the "shadow-ai-detection" room.
// Script: docs/campaign/113-shadow-ai-detection.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Northwick Logistics, a freight company with no written AI policy and one approved
// AI tool (Loadwise Assist, for a Customer Service pilot group). The readings name no lead, so the handler
// is Lennox Tolliver, IT Security Lead at Northwick (both names checked unused).
// Signature mechanic: hunting unsanctioned AI in secure web gateway (Zscaler) rows: sanctioned against
// unsanctioned destinations, uploads against browsing, read in the order who, where, which direction,
// what the gateway did.
// Game mix: codebreak + intercept + spotdiff (arcade), plus reader x2, queue, trace, inspect, worksheet
// and sort (field and guided work).
// Lab data differs from the graded tasks. The graded rows name Sana Mirza, Callum Reyes, Ben Whitlow and
// the hosts scribepilot, draftmate, aiweekly and tranquill-haulage; the labs use other Northwick staff and
// other hosts (sheetsage, tidyprompt, lingoport, voxnote, promptdigest, copyloom, palletline, edgehub).
// The row-reading lab is a GET download by Procurement, never an upload (la1). The intercept uses other
// hosts and values than q1's four rows, and its sanctioned-host card is a user outside the pilot group.
// The ac1 drill's benign alert is a supplier test upload confirmed through Verify, not a pilot member on
// the approved tool; its other alerts are a rule written on the wrong size field and a Legal upload to an
// unapproved translator. The consent lab is an admin consent (AllPrincipals) for the approved tool with
// Sites.Read.All; the graded record is a single-user consent (Principal) with Mail.Read and Files.Read.All
// (la2); the remediation sort works on a tenant-wide grant to another app (Fleet Brief AI) and never
// lists la2's four options together. The trace follows a desktop meeting-notes app across DNS, endpoint, extension and consent logs,
// with asks about the data, never which log answers which question (m1). The header lab uses
// Google's sign-in, not an approved AI service (q2). The DNS labs teach registered domains and a
// substring rule on other names; the graded misfire is never shown (ac2). The worksheet ranks October
// hosts; the graded flag ranks a different week (f1). The decision sort uses other tools and
// has no team relying on a tool and no approved AI replacement (q3); no lab asks the inventory
// order, which appears only as data in the worksheet fieldNote, on a 2025 file-sharing clean-up (o1).

export const SHADOW_AI_DETECTION: RoomExperience = {
  roomId: "shadow-ai-detection",
  codename: "Operation Off the Books",
  theme: "offthebooks",
  handler: { name: "Lennox Tolliver", role: "IT Security Lead, Northwick Logistics" },
  briefing: [
    "Northwick Logistics. Freight for retailers across the north of England, and not one written line on AI.",
    "IT approved a single AI tool for a single pilot group. The gateway says people use a lot more than that.",
    "Some of it is browsing. Some of it is files leaving the building. Some of it never touches the gateway at all.",
    "Lennox Tolliver wants every tool found, named and given a decision before Friday.",
  ],
  mission: "Read a gateway row in the right order, tell uploads from visits and sanctioned from unsanctioned use, follow a tool past the gateway into DNS, endpoint and consent logs, catch a rule that misfires, and turn the week into an inventory with a decision for each tool.",
  estimate: "~50 min",
  look: { primary: "#67e8f9", secondary: "#fcd34d", warn: "#f87171" },
  scene: "facilityoffthebooks",
  layout: "facility",
  stations: [
    {
      id: "gateway",
      label: "The Gateway Row",
      topic: "The gateway fields · who, where, which direction, what the gateway did · visit, shadow use, sanctioned use",
      tagline: "Who sent what, and to whom?",
      building: "control",
      taskIds: ["shai-r1", "shai-q1", "shai-la1"],
    },
    {
      id: "pilot",
      label: "The Pilot Group",
      topic: "True positive, benign true positive and false positive · what the row cannot tell you",
      tagline: "The rule fired. Was it wrong?",
      building: "office",
      taskIds: ["shai-ac1"],
    },
    {
      id: "beyond",
      label: "Beyond the Gateway",
      topic: "DNS · endpoint apps and extensions · the consent event · personal or corporate account",
      tagline: "Where the gateway cannot see",
      building: "wing",
      taskIds: ["shai-r2", "shai-la2", "shai-q2", "shai-m1"],
    },
    {
      id: "misfire",
      label: "Wide but Shallow",
      topic: "DNS matching · registered domains · substring rules",
      tagline: "A name that only looks like AI",
      building: "emergency",
      taskIds: ["shai-ac2"],
    },
    {
      id: "register",
      label: "The Register",
      topic: "The AI inventory · the decision options · people first · ranking by data sent",
      tagline: "Every tool gets an entry",
      building: "archive",
      taskIds: ["shai-r3", "shai-o1", "shai-q3", "shai-f1"],
      boss: true,
    },
  ],
  personas: {
    "shai-q1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "Four rows from Monday. Which one do we chase?" },
    "shai-la1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "Nobody here knows that host. Read the row in order and tell me what it says." },
    "shai-ac1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "The upload rule fired on a Customer Service laptop. Work it through before you label it." },
    "shai-la2": { name: "Lennox Tolliver", role: "IT Security Lead", line: "The identity team sent this over. What did he agree to, and what do we do first?" },
    "shai-q2": { name: "Lennox Tolliver", role: "IT Security Lead", line: "The board wants company accounts only on approved tools. How do we enforce that on our network?" },
    "shai-m1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "Five questions, five logs. Put each where it is answered." },
    "shai-ac2": { name: "Lennox Tolliver", role: "IT Security Lead", line: "A DNS alert from the warehouse, just after six in the morning. What is it really?" },
    "shai-o1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "I want this to run every quarter without you. Give me the steps in order." },
    "shai-q3": { name: "Lennox Tolliver", role: "IT Security Lead", line: "Dispatch has a habit and the supplier failed review. What do we decide?" },
    "shai-f1": { name: "Lennox Tolliver", role: "IT Security Lead", line: "Here is the weekly summary. Which name goes to the top of the register?" },
  },
  briefings: {
    // ── Reading 1: the gateway row ──
    "shai-r1": [
      {
        kind: "reader",
        title: "Read One Gateway Row",
        teaches: "Reading a secure web gateway row in a fixed order: who, where, which direction, what the gateway did. It practices the field table and the reading order of the first reading on a row from another team. On the job every shadow AI hunt starts with rows like this one.",
        hints: [
          "Who sits in user and department. Where sits in hostname, url and urlcategory. Direction sits in requestmethod and the two size fields.",
          "requestsize counts bytes the laptop sent; responsesize counts bytes the site sent back. Compare the two before you decide which way the data went.",
        ],
        primer: {
          title: "One row, four questions",
          points: [
            "**Who:** `user` and `department`. Finance, HR (human resources) and Legal hold the data that hurts most when it leaves.",
            "**Where:** `hostname` and `urlcategory`. Zscaler puts generative AI sites in the category **AI and ML Applications**.",
            "**Which direction:** `requestmethod` (GET fetches, POST sends) and `requestsize`, the bytes the device sent. Upload volume is the request size, never the response size.",
            "**What the gateway did:** `action`. Allowed means the request went through.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "`requestmethod: POST`, `requestsize: 1,204`, `responsesize: 38,900`: a typed prompt went out, an answer came back.",
              "`requestmethod: GET`, `requestsize: 610`, `responsesize: 512,000`: a page was fetched. Nothing of note left the device.",
            ],
          },
        },
        prompt: "Lennox pulls one row from Wednesday's AI and ML Applications report: a Procurement laptop at the Doncaster depot and a site nobody approved. Read it in order, then answer each objective from the row itself.",
        source: "Zscaler web log (NSS feed, JSON) · AI and ML Applications · 18 Nov 2026",
        header: ["{"],
        lines: [
          '  "datetime": "2026-11-18 10:14:07",',
          '  "event_id": "7438112093350617092",',
          '  "user": "t.wilk@northwick-logistics.example",',
          '  "department": "Procurement",',
          '  "devicehostname": "NWL-LT-0298",',
          '  "location": "Doncaster-Depot",',
          '  "ClientIP": "10.44.27.15",',
          '  "hostname": "app.sheetsage.example",',
          '  "url": "app.sheetsage.example/templates/rate-card-2027.xlsx",',
          '  "urlcategory": "AI and ML Applications",',
          '  "appname": "SheetSage",',
          '  "requestmethod": "GET",',
          '  "requestsize": 742,',
          '  "responsesize": 6381904,',
          '  "status": "200",',
          '  "action": "Allowed",',
          '  "reason": "Allowed"',
        ],
        notes: {
          0: "datetime: when the request was made. It orders rows, it does not say who.",
          1: "event_id: the gateway's own ID for this row. Useful for a ticket, not for a verdict.",
          4: "devicehostname: the laptop. With ClientIP it says which device, not which person.",
          5: "location: the site whose traffic the gateway saw. It changes nothing about the risk.",
          8: "url: the full address. Here it is a file being fetched from the site.",
          9: "urlcategory: the label the gateway gave the site. It is your starting filter.",
          14: "status: the site's HTTP answer. 200 means it worked, in whichever direction.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [2], task: "Start with who. Tap the line that names the person.", hint: "An email address, not a device name.", why: "user names the person signed in to the gateway agent. department, on the next line, says which team: Procurement." },
          { id: "o2", type: "value", answer: ["GET"], task: "Which direction? Type the request method.", hint: "One of two words: one fetches, one sends.", why: "GET fetches a page or a file. A POST would be the device sending data to the site." },
          { id: "o3", type: "line", answer: [12], task: "Tap the line that shows how much the laptop sent to the site.", hint: "Upload volume is one of the two size fields.", why: "requestsize: 742 bytes. That is a request header and a few parameters, nowhere near a file." },
          { id: "o4", type: "value", answer: ["6381904"], task: "How many bytes did the site send back? Type the number.", hint: "The other size field.", why: "responsesize is about 6.4 MB: a spreadsheet template came down to the laptop. A big response is a download, not a leak." },
          { id: "o5", type: "line", answer: [15], task: "Last question: what did the gateway do? Tap the line.", hint: "Allowed or Blocked, and a separate line says why.", why: "action: Allowed. The request went through, so the download happened." },
        ],
        lesson: "Read every row the same way: who, where, which direction, what the gateway did. This one is a visit that fetched a file: GET, a tiny request, a large response. It goes in the inventory as a tool people reach, not as data that left.",
        fieldNote: "In Zscaler these fields come through the NSS feed. Sent as CEF into Microsoft Sentinel, they land in CommonSecurityLog, where requestsize arrives as SentBytes and responsesize as ReceivedBytes. Filter on the AI category first, then sort by request size.",
      },
      {
        kind: "intercept",
        title: "Upload or Visit?",
        teaches: "Telling the three kinds of AI row apart at speed: a visit, shadow use (data sent to a host that is not the approved tool), and use the approval does not cover. It practices the three kinds of row in the first reading. On the job this is how an analyst thins a long category report down to the rows worth a finding.",
        hints: [
          "Read the method and the request size first: did data leave the laptop, or did a page come back?",
          "If data left, check the host and the team. The approval covers one tool and one pilot group, and nothing else.",
        ],
        primer: {
          title: "Three kinds of row",
          points: [
            "**A visit:** GET requests with a small request size. Someone looked at a page. A large response does not change that.",
            "**Shadow use:** a POST with data to a host that is not the approved tool. This is what you hunt.",
            "**Sanctioned use:** traffic to the approved tool by the group the approval covers. The same tool used by anyone else is outside the approval.",
          ],
          example: {
            label: "Worked example (a law firm)",
            lines: [
              "The firm approved one drafting assistant for its Litigation team only.",
              "A Litigation paralegal POSTs 40 KB to it: sanctioned. A Tax partner POSTs 2 MB to it: outside the approval. Anyone POSTing to another AI host: shadow use.",
            ],
          },
        },
        prompt: "Wednesday's AI and ML Applications rows drop toward Northwick's data, one at a time. Open a finding for every row where data went somewhere the approval does not cover. Let visits and covered use through.",
        protect: "Northwick's data",
        blockLabel: "Open a finding",
        passLabel: "No finding",
        seconds: 12,
        items: [
          { id: "i1", text: "POST · chat.tidyprompt.example", sub: "Finance · requestsize 4,812,330 · Allowed", bad: true, why: "Almost 5 MB sent to a host that is not the approved tool, from Finance. That is a file or a very long paste: shadow use." },
          { id: "i2", text: "GET · chat.tidyprompt.example", sub: "Marketing · requestsize 701 · responsesize 2,340,118", bad: false, why: "A GET with a 701-byte request. The 2.3 MB came back to the laptop: a page load, not an upload. A visit." },
          { id: "i3", text: "POST · translate.lingoport.example", sub: "Legal · requestsize 312,904 · Allowed", bad: true, why: "Legal sent about 300 KB to an AI translator nobody approved. Legal text is among the data that hurts most when it leaves." },
          { id: "i4", text: "GET · news.promptdigest.example", sub: "IT · requestsize 455 · responsesize 88,210", bad: false, why: "Someone read an AI news page. GET, tiny request: a visit." },
          { id: "i5", text: "POST · assist.loadwise.example", sub: "Payroll · requestsize 1,906,442 · not in the pilot group", bad: true, why: "The host is the approved tool, but the approval covers the Customer Service pilot only. Payroll sending almost 2 MB is outside it." },
          { id: "i6", text: "POST · app.sheetsage.example", sub: "Finance · requestsize 9,120,556 · Allowed", bad: true, why: "About 9 MB from Finance to an unapproved spreadsheet assistant. Shadow use, and a large one." },
          { id: "i7", text: "GET · app.sheetsage.example/pricing", sub: "Procurement · requestsize 622", bad: false, why: "Someone looked at a pricing page. A visit, worth an inventory line, not a finding." },
          { id: "i8", text: "GET · assist.loadwise.example/help", sub: "Warehouse · requestsize 588", bad: false, why: "A help page of the approved tool, fetched. Nothing was sent, so nothing falls outside the approval." },
          { id: "i9", text: "POST · api.voxnote.example/meetings", sub: "Sales · requestsize 26,004,117 · Allowed", bad: true, why: "26 MB to a meeting-notes AI: an audio recording, most likely. Shadow use." },
          { id: "i10", text: "GET · chat.tidyprompt.example/login", sub: "Legal · requestsize 830", bad: false, why: "A sign-in page loaded, nothing sent yet. A visit. Keep watching the host, but there is no upload to chase." },
        ],
        lesson: "Direction first, then destination, then who. A GET with a small request is a visit, however big the response. A POST with data is a finding unless the host is the approved tool and the person is in the group the approval names.",
        fieldNote: "In the Zscaler admin portal this is Analytics > Web Insights > Logs, filtered on URL Category AI and ML Applications and Request Method POST. An analyst then sorts by Request Size and opens a finding per user and host.",
      },
    ],

    // ── Drill before the graded triage of the upload rule ──
    "shai-ac1": [
      {
        kind: "queue",
        title: "One Rule, Three Alerts",
        teaches: "Separating three outcomes of one detection rule: a true positive to escalate, a benign true positive that is authorized, and a false positive where the rule itself is wrong. It practices the end of the first reading. On the job the label decides whether the rule is tuned, the alert closed, or a finding opened.",
        hints: [
          "First ask whether the rule caught what it was written for: data sent to the AI category. Check which size field the rule really used.",
          "If the rule caught a real upload, the question becomes authorization. Ask the owner with Verify with IT before you choose.",
        ],
        primer: {
          title: "Three labels, three meanings",
          points: [
            "**True positive:** the rule caught what it looks for and nothing authorizes it. Escalate.",
            "**Benign true positive:** the rule caught what it looks for, and the activity is authorized. Close with the reason, keep the rule.",
            "**False positive:** the rule fired on something it was never meant to match. The rule is at fault, so fix the rule.",
            "The gateway row cannot show approvals. Authorization comes from outside it: a ticket, a group, an owner.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: new forwarding rule in a mailbox. It fires for the mailroom on an approved change: benign true positive.",
              "It fires because an old rule was saved again unchanged: false positive, the rule matched a non-change.",
            ],
          },
        },
        prompt: "Northwick's rule \"Upload over 1 MB to the AI and ML category\" fired three times on Wednesday afternoon. Open each alert, read the fields, and close or escalate it the way Lennox would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, fix the rule", tone: "close" },
          { id: "esc", label: "Escalate: open a shadow AI finding", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "14:22", severity: "Low", rule: "Upload over 1 MB to the AI and ML category", entity: "r.akande (IT Security)",
            fields: [
              { k: "user", v: "r.akande@northwick-logistics.example" },
              { k: "department", v: "IT Security" },
              { k: "hostname", v: "app.sheetsage.example" },
              { k: "url", v: "app.sheetsage.example/api/import" },
              { k: "requestmethod", v: "POST" },
              { k: "requestsize", v: "3,145,912" },
              { k: "action", v: "Allowed" },
            ],
            context: "Northwick's supplier reviews include a test upload by the security team, to see what the tool keeps and where it stores it.",
            verify: { result: "confirmed", message: "Review ticket SEC-0412: Ruth Akande is assessing SheetSage today, 14:00 to 16:00, with a test upload of a synthetic spreadsheet that holds no company data." },
            answer: "btp",
            why: "The rule caught exactly what it was written for: a 3 MB POST to the AI category. The review ticket authorizes it and the file is synthetic, so it is a benign true positive. Note the ticket on the alert and keep the rule.",
          },
          {
            id: "a2", time: "15:05", severity: "Low", rule: "Upload over 1 MB to the AI and ML category", entity: "m.leigh (Warehouse)",
            fields: [
              { k: "user", v: "m.leigh@northwick-logistics.example" },
              { k: "hostname", v: "news.promptdigest.example" },
              { k: "url", v: "news.promptdigest.example/media/webinar-0917.mp4" },
              { k: "requestmethod", v: "GET" },
              { k: "requestsize", v: "690" },
              { k: "responsesize", v: "48,227,301" },
              { k: "transactionsize", v: "48,227,991" },
              { k: "action", v: "Allowed" },
            ],
            context: "The rule's condition reads: urlcategory is AI and ML Applications and transactionsize is greater than 1000000.",
            answer: "fp",
            why: "Nothing was uploaded: 690 bytes went out and a 48 MB video came back. The rule tests transactionsize, which adds both directions, so every big download trips it. That is a false positive. Rewrite the condition on requestsize.",
          },
          {
            id: "a3", time: "16:41", severity: "Medium", rule: "Upload over 1 MB to the AI and ML category", entity: "e.brooks (Legal)",
            fields: [
              { k: "user", v: "e.brooks@northwick-logistics.example" },
              { k: "department", v: "Legal" },
              { k: "hostname", v: "translate.lingoport.example" },
              { k: "url", v: "translate.lingoport.example/api/documents" },
              { k: "requestmethod", v: "POST" },
              { k: "requestsize", v: "6,804,113" },
              { k: "action", v: "Allowed" },
            ],
            context: "Legal handles customs disputes for clients in four countries and often works with documents in other languages.",
            verify: { result: "unverified", message: "IT has no approval and no supplier review for Lingoport Translate. Legal's manager did not know the team used it." },
            answer: "esc",
            why: "The rule caught a real 6.8 MB upload from Legal to a tool with no approval and no review. True positive: open a shadow AI finding. The need behind it (translation) is real, so the finding should end in a decision, not a reprimand.",
          },
        ],
        fieldNote: "In Sentinel the verdict is the incident's Classification: True positive, Benign positive or False positive. Benign positive is the portal's name for a benign true positive, and the reason goes in the closing comment.",
      },
    ],

    // ── Reading 2: beyond the gateway ──
    "shai-r2": [
      {
        kind: "trace",
        title: "One Tool, Four Surfaces",
        teaches: "Following one AI tool across the four places the gateway cannot see: the DNS resolver log, endpoint network events, the browser extension inventory and the identity provider's audit log. It practices the second reading section by section. On the job this is how an analyst finds the whole footprint of a tool, not just its web rows.",
        hints: [
          "Read the column headers of each step before the rows, then look for the address, device, account or app you learned in the step before.",
          "Keep the laptop and the person from the earlier steps in mind, and match on the tool's own registered domain, never on letters that merely look alike.",
        ],
        primer: {
          title: "What each row holds",
          points: [
            "A **resolver row** holds a client address, a name and an answer, nothing more. Judge the name by its owner, the registered domain.",
            "An **endpoint network row** holds the device, the account and the process file. chrome.exe or msedge.exe is a browser; a vendor's own .exe is an installed program, which may skip the gateway.",
            "An **extension row** holds the add-on, its browser, its permissions text and its install date.",
            "A **Consent to application row** holds the initiator, the target app and the grant. After Accept, the supplier reads data cloud to cloud.",
          ],
          example: {
            label: "Worked example (another tool)",
            lines: [
              "Resolver: 10.9.1.4 asked for api.inkwell.example. Endpoint: on that device, inkwell.exe opened the connection, not the browser.",
              "So the tool is an installed app, and its traffic may never reach the gateway.",
            ],
          },
        },
        prompt: "Wednesday 18 November. A Sales manager found a meeting summary with a VoxNote footer in a shared folder, yet the gateway has no VoxNote row from Sales this week. Lennox wants the tool's whole footprint. Click the row that answers each step.",
        lead: "VoxNote, a meeting-notes AI (registered domain voxnote.example), Wednesday morning, no gateway rows from Sales",
        steps: [
          {
            id: "s1",
            ask: "Which row's name is owned by voxnote.example?",
            source: "Infoblox query log",
            columns: ["@timestamp", "source.ip", "dns.question.name", "dns.question.type", "dns.response_code"],
            rows: [
              ["08:52:10", "10.44.31.77", "voxnotes.palletline.example", "A", "NOERROR"],
              ["08:58:41", "10.44.18.23", "api.voxnote.example", "A", "NOERROR"],
              ["09:01:05", "10.44.12.40", "assist.loadwise.example", "A", "NOERROR"],
              ["09:03:19", "10.44.60.12", "ntp.northwick-logistics.example", "A", "NOERROR"],
              ["09:07:44", "10.44.22.9", "voxnote.example.edgehub.example", "A", "NXDOMAIN"],
            ],
            answer: 1,
            why: "api.voxnote.example sits under voxnote.example, the tool's own registered domain. voxnotes.palletline.example belongs to palletline.example and voxnote.example.edgehub.example to edgehub.example: the letters match, the owner does not.",
            learned: "10.44.18.23 looked up api.voxnote.example at 08:58",
          },
          {
            id: "s2",
            ask: "Find the 08:58 connection to api.voxnote.example from 10.44.18.23.",
            source: "DeviceNetworkEvents",
            columns: ["Timestamp", "DeviceName", "LocalIP", "InitiatingProcessFileName", "InitiatingProcessAccountName", "RemoteUrl"],
            rows: [
              ["08:31:52", "NWL-LT-0519", "10.44.18.23", "msedge.exe", "g.pryce", "intranet.northwick-logistics.example"],
              ["08:58:40", "NWL-LT-0519", "10.44.18.23", "chrome.exe", "g.pryce", "mail.northwick-logistics.example"],
              ["08:58:41", "NWL-LT-0519", "10.44.18.23", "VoxNote.exe", "g.pryce", "api.voxnote.example"],
              ["09:20:55", "NWL-LT-0519", "10.44.18.23", "svchost.exe", "SYSTEM", "update.os-vendor.example"],
            ],
            answer: 2,
            why: "VoxNote.exe, not a browser, opened the connection: an installed desktop app, which is why the gateway has no row. The 08:31 Edge row and the 08:58:40 Chrome row are the same laptop reaching company sites, and the 09:20 row is the system updater. Always join on the device, the time and the destination, not the IP alone.",
            learned: "NWL-LT-0519 belongs to Gareth Pryce (g.pryce, Sales) and runs the VoxNote desktop app",
          },
          {
            id: "s3",
            ask: "Which add-on on NWL-LT-0519 holds access to all websites?",
            source: "Vulnerability management · Browser extensions",
            columns: ["DeviceName", "Browser", "ExtensionName", "Permissions", "Installed"],
            rows: [
              ["NWL-LT-0519", "Chrome", "Northwick Password Vault", "Read and change data on northwick-logistics.example", "2025-03-02"],
              ["NWL-LT-0519", "Chrome", "PDF Quick View", "Read and change data on pages you open as PDF", "2026-01-14"],
              ["NWL-LT-0233", "Chrome", "TidyPrompt Sidebar", "Read and change all your data on all websites", "2026-10-21"],
              ["NWL-LT-0519", "Chrome", "VoxNote Meeting Helper", "Read and change all your data on all websites", "2026-11-09"],
            ],
            answer: 3,
            why: "VoxNote Meeting Helper, on this laptop, can read every page Gareth opens. The TidyPrompt add-on is a real lead too, but it is on another laptop: note it for the inventory and stay on this tool.",
            learned: "VoxNote Meeting Helper extension installed 9 Nov, all-sites access",
          },
          {
            id: "s4",
            ask: "Which record shows g.pryce granting a VoxNote app?",
            source: "AuditLogs (Entra ID)",
            columns: ["TimeGenerated", "OperationName", "InitiatedBy", "TargetResources", "ConsentAction.Permissions"],
            rows: [
              ["10 Nov 09:32", "Consent to application", "adm.s.quayle@northwick-logistics.example", "Loadwise Assist", "ConsentType: AllPrincipals, Scope: User.Read Sites.Read.All"],
              ["17 Nov 16:20", "Consent to application", "g.pryce@northwick-logistics.example", "VoxNote Calendar Sync", "ConsentType: Principal, Scope: User.Read Calendars.Read offline_access"],
              ["18 Nov 09:14", "Consent to application", "n.ferris@northwick-logistics.example", "VoxNote Calendar Sync", "ConsentType: Principal, Scope: User.Read"],
              ["18 Nov 11:02", "Consent to application", "g.pryce@northwick-logistics.example", "Northwick Expenses", "ConsentType: Principal, Scope: User.Read"],
            ],
            answer: 1,
            why: "Gareth, VoxNote Calendar Sync, his own calendar with offline_access: the app holds a refresh token and can keep reading his meetings after he signs out, until the grant is revoked. The 18 Nov VoxNote row is a second person to add to the inventory, the expenses row is an internal app, and the first row is an admin grant for the approved tool.",
            learned: "VoxNote Calendar Sync holds Calendars.Read and offline_access for g.pryce",
          },
        ],
        fieldNote: "In Microsoft Defender XDR these are the DeviceNetworkEvents table and Vulnerability management > Inventories > Browser extensions; consent lands in Entra AuditLogs. Next step: add VoxNote to the inventory with three surfaces (app, extension, connected app) and two people.",
      },
      {
        kind: "reader",
        title: "Read a Consent Record",
        teaches: "Reading an Entra Consent to application record: who clicked Accept, which app received the grant, whether one user or the whole tenancy, and which scopes reach content. It practices the consent section of the second reading on an admin grant. On the job this is how every connected-app alert is read.",
        hints: [
          "Who sits under initiatedBy, the app under targetResources displayName. The grant itself is inside the ConsentAction.Permissions value.",
          "ConsentType says one user or everyone; the IsAdminConsent and OnBehalfOfAll lines confirm it. In the scope list, User.Read is only sign-in and profile.",
        ],
        primer: {
          title: "Three parts of a consent record",
          points: [
            "`initiatedBy.user`: who clicked Accept. `targetResources[0].displayName`: the app that received the grant.",
            "`ConsentType`: **Principal** is one user, for data related only to that account. The other value is an administrator granting for the whole tenancy.",
            "`Scope`: the permissions. User.Read is sign-in and profile. Mail.Read, Calendars.Read, Files.Read.All or Sites.Read.All reach content. offline_access keeps access going without a new two-factor check.",
          ],
          example: {
            label: "Worked example (another record)",
            lines: [
              "`ConsentType: Principal, Scope: User.Read Contacts.Read`",
              "One user let an app read their own contacts. No offline_access, so the access lapses when the session does.",
            ],
          },
        },
        prompt: "Before the pilot started, Northwick's identity admin connected the approved tool to the company's SharePoint knowledge base. Lennox wants you to read that record cold, so that the next one is easy. Answer each objective from the record.",
        source: "Entra audit log · ApplicationManagement · fields shown without the azure.auditlogs.properties prefix",
        header: ["{"],
        lines: [
          '  "operationName": "Consent to application",',
          '  "category": "ApplicationManagement",',
          '  "activityDateTime": "2026-11-10T09:32:18Z",',
          '  "result": "success",',
          '  "initiatedBy.user.userPrincipalName": "adm.s.quayle@northwick-logistics.example",',
          '  "initiatedBy.user.ipAddress": "198.51.100.17",',
          '  "targetResources[0].type": "ServicePrincipal",',
          '  "targetResources[0].displayName": "Loadwise Assist",',
          '  "targetResources[0].modifiedProperties[0].displayName": "ConsentContext.IsAdminConsent",',
          '  "targetResources[0].modifiedProperties[0].newValue": "\\"True\\"",',
          '  "targetResources[0].modifiedProperties[1].displayName": "ConsentContext.IsAppOnly",',
          '  "targetResources[0].modifiedProperties[1].newValue": "\\"False\\"",',
          '  "targetResources[0].modifiedProperties[2].displayName": "ConsentContext.OnBehalfOfAll",',
          '  "targetResources[0].modifiedProperties[2].newValue": "\\"True\\"",',
          '  "targetResources[0].modifiedProperties[3].displayName": "ConsentContext.Tags",',
          '  "targetResources[0].modifiedProperties[3].newValue": "\\"WindowsAzureActiveDirectoryIntegratedApp\\"",',
          '  "targetResources[0].modifiedProperties[4].displayName": "ConsentAction.Permissions",',
          '  "targetResources[0].modifiedProperties[4].newValue": "\\"ConsentType: AllPrincipals, Scope: User.Read Sites.Read.All, CreatedDateTime: 2026-11-10T09:32:18Z\\"",',
          '  "loggedByService": "Core Directory"',
        ],
        notes: {
          0: "operationName: the event. Every consent, by a user or an admin, uses this name.",
          1: "category: where the event is filed in the audit log.",
          2: "activityDateTime: when the grant was made, in UTC.",
          3: "result: the grant succeeded. A failed consent would still be worth a look.",
          5: "ipAddress: Northwick's public egress address. It says from where, not who.",
          6: "type: ServicePrincipal, the app's identity inside Northwick's tenant.",
          10: "IsAppOnly: the line that names the setting. Its value sits on the next line.",
          11: "IsAppOnly False: the app acts on behalf of signed-in users (delegated permissions), not as itself.",
          14: "Tags: a label the directory adds to the app. It says nothing about who may use it.",
          15: "The Tags value: the app is integrated with the directory. Not a grant.",
          18: "loggedByService: the directory service that wrote the record.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [4], task: "Tap the line that names the person who clicked Accept.", hint: "Look under initiatedBy.", why: "initiatedBy.user.userPrincipalName: an admin account (adm.) of the identity team." },
          { id: "o2", type: "line", answer: [7], task: "Tap the line that names the app that received the grant.", hint: "The target, not the initiator.", why: "targetResources[0].displayName: Loadwise Assist, the one approved tool." },
          { id: "o3", type: "value", answer: ["AllPrincipals"], task: "Type the ConsentType value.", hint: "It is inside the ConsentAction.Permissions value.", why: "AllPrincipals: an administrator granted it for every user in the tenancy. A single user's grant would read Principal." },
          { id: "o4", type: "line", answer: [9, 13], task: "Tap a line that confirms this was an administrator's grant for everyone.", hint: "Two ConsentContext lines answer it.", why: "IsAdminConsent True and OnBehalfOfAll True agree with the ConsentType." },
          { id: "o5", type: "value", answer: ["Sites.Read.All"], task: "Type the one scope in the list that reaches content, not only the profile.", hint: "The scope list has two entries; one is sign-in and profile.", why: "Sites.Read.All lets the app read SharePoint sites across the tenancy. User.Read is only sign-in and profile." },
        ],
        lesson: "Read every consent the same way: who, which app, one user or everyone, which scopes. An admin grant to the approved tool is expected; the same shape for an unknown app would be a serious finding. No offline_access here, so the app's access depends on live sessions.",
        fieldNote: "In the Entra admin center this sits under Enterprise applications > the app > Permissions (admin and user consent tabs). The ConsentType and the scopes are what an analyst copies into the inventory entry for the app.",
      },
      {
        kind: "sort",
        title: "Cut Off a Connected App",
        teaches: "Telling a step that ends a connected app's access, and keeps it ended, from one that only pauses it or does not touch it at all. It practices the connected apps section of the second reading on a tenant-wide grant. On the job it decides the first remediation for an unwanted connected app.",
        hints: [
          "Ask where the grant lives. The supplier reads cloud to cloud, so only a change in the identity provider touches its access.",
          "Then ask what happens tomorrow: as long as users may still consent to apps, anything removed can simply be granted again.",
        ],
        primer: {
          title: "Two questions for every remediation",
          points: [
            "Does it end the app's access **now**? Only changes to the app or its grant in the identity provider do.",
            "Does it keep the access **ended**? If users may still consent, an app that was removed can come back with the next Accept.",
            "Tags and clean-ups of what the app already wrote change nothing about what it can still read.",
          ],
          example: {
            label: "Worked example (a chat platform)",
            lines: [
              "A workspace admin uninstalls an unwanted bot while every member may still add apps. A member adds it again the next morning.",
              "The admin blocks the bot in the app directory instead: it stays installed nowhere and cannot be added.",
            ],
          },
        },
        prompt: "During a vendor demo last month an admin consented Fleet Brief AI for everyone (ConsentType AllPrincipals, Sites.Read.All with offline_access). The supplier failed review since. Sort each proposed step by what it really does to the app's access.",
        buckets: [
          { id: "keep", label: "Ends access and keeps it ended" },
          { id: "pause", label: "Ends access for now only" },
          { id: "none", label: "Leaves access untouched" },
        ],
        items: [
          { id: "f1", text: "Set the Fleet Brief AI enterprise app so that users cannot sign in to it, and leave the app in place", bucket: "keep", why: "The app object stays, switched off: no new tokens for anyone, and with sign-in disabled a fresh Accept by a user cannot bring it back to life." },
          { id: "f2", text: "Remove Fleet Brief AI from the tenant while users may still consent to apps", bucket: "pause", why: "Access ends today, but the next user who clicks Accept on its prompt creates it again, with a fresh grant." },
          { id: "f3", text: "Revoke the tenant-wide permission grant while user consent stays open", bucket: "pause", why: "The grant is gone, but any user can consent for their own data again tomorrow." },
          { id: "f4", text: "Revoke the grant and require admin approval for every new consent", bucket: "keep", why: "Access ends, and a new grant now needs an administrator to say yes." },
          { id: "f5", text: "Tag Fleet Brief AI Unsanctioned in the CASB, with no integration connected", bucket: "none", why: "A discovery tag with nothing enforcing it blocks nothing, and the grant lives in the identity provider anyway." },
          { id: "f6", text: "Delete the summaries Fleet Brief AI already saved to SharePoint", bucket: "none", why: "It cleans up the output, not the access: the app can still read every site tomorrow." },
        ],
        fieldNote: "In the Entra admin center these live under Enterprise applications (the app's Properties and Permissions pages) and under Enterprise applications > Consent and permissions for the user consent setting. Record the step taken and its time in the inventory entry.",
      },
      {
        kind: "inspect",
        title: "The Header the Gateway Adds",
        teaches: "How a service can be told which organization may sign in from a company network, and what the gateway has to be able to do to the traffic for that to work. It practices the personal or corporate account section of the second reading on Google's sign-in. On the job it is the control behind company accounts only.",
        hints: [
          "Open the line that the gateway added. It names an organization, and the service enforces it.",
          "Then open the line that explains how the gateway could add anything to an encrypted request at all.",
        ],
        primer: {
          title: "Why a row cannot see the account",
          points: [
            "A gateway row to an approved service looks the same for the company workspace and for a private account opened with a personal address.",
            "Some services accept a header that names the allowed organization and refuse every other account. Google's is `X-GoogApps-Allowed-Domains`; ChatGPT's is `ChatGPT-Allowed-Workspace-Id`; Claude's is `anthropic-allowed-org-ids`.",
            "**TLS** (Transport Layer Security) encrypts web traffic, so the gateway must decrypt and re-encrypt (TLS inspection) to add the header.",
          ],
          example: {
            label: "Worked example (another firm)",
            lines: [
              "A firm inserts its own domain in the Google header. A temp signs in with a personal Gmail account from the office.",
              "Google refuses the sign-in and shows that the network only allows the firm's domain.",
            ],
          },
        },
        prompt: "Northwick also uses Google services with two large retail customers. Lennox shows you one sign-in request as the gateway forwards it to Google. Open each line to see what it does.",
        artifact: "Sign-in request after the gateway · TLS inspection on · NWL-LT-0298",
        items: [
          { id: "h1", text: "POST /signin/v2/identifier  Host: accounts.google.example", tag: "The service's sign-in", tone: "info", note: "The provider's sign-in page. In this lab every domain ends in .example; on the job it is the provider's real host." },
          { id: "h2", text: "X-GoogApps-Allowed-Domains: northwick-logistics.example", tag: "Inserted by the gateway", tone: "trust", note: "The laptop never sent this line. The gateway added it, and Google now refuses any account outside northwick-logistics.example. A private account cannot sign in from Northwick's network." },
          { id: "h3", text: "TLS: decrypted and re-encrypted at the gateway", tag: "What makes the header possible", tone: "warn", note: "The request is encrypted. The gateway can add a header only if it opens the request, so the service must be in the TLS inspection policy. A host exempt from inspection gets no header and no restriction." },
          { id: "h4", text: "Cookie: (session cookie, unchanged)", tag: "Untouched", tone: "info", note: "The header does not read or change the session. It only tells the service which organization may sign in." },
          { id: "h5", text: "Client: NWL-LT-0298 via the gateway agent", tag: "Only what the gateway carries", tone: "warn", note: "A laptop on home Wi-Fi without the agent sends no row and gets no header. The restriction is only as wide as the gateway's reach." },
        ],
        fieldNote: "In Zscaler this is configured as a Tenant Profile attached to a Cloud App Control rule, with SSL inspection enabled for the service. Test it from a managed laptop with a private account before announcing it.",
      },
    ],

    // ── Drills before the graded DNS alert ──
    "shai-ac2": [
      {
        kind: "codebreak",
        title: "Who Owns the Name?",
        teaches: "Finding the registered domain of a name in a DNS log: the part without subdomains, which tells you who owns the name. It practices the DNS section of the second reading. On the job it is the first check on every DNS hit for a watched service.",
        hints: [
          "Read the name from the right. Drop the .example ending; the label just before it is the owner.",
          "A brand name on the left side of a name is only a subdomain. Anyone who owns the right side can write any words on the left.",
        ],
        primer: {
          title: "Registered domain",
          points: [
            "The **registered domain** is the name without its subdomains: the label bought from a registrar plus its ending.",
            "Everything to its left is chosen freely by the owner, including another company's brand.",
            "A DNS query proves only that a device looked a name up. It carries no user, no size and no path.",
          ],
          example: {
            label: "Worked example (made-up names)",
            lines: [
              "`files.eu.inkwell.example`: registered domain inkwell.example.",
              "`inkwell.example.cdnzone.example`: registered domain cdnzone.example. The brand is a subdomain.",
            ],
          },
        },
        prompt: "Lennox reads you lines from Northwick's resolver log. For each, type the registered domain without the .example ending.",
        tries: 6,
        rounds: [
          { id: "c1", clue: "api.eu.sheetsage.example", answer: "SHEETSAGE", why: "Drop the subdomains api and eu: the name belongs to sheetsage.example, the spreadsheet assistant." },
          { id: "c2", clue: "sheetsage.example.edgehub.example", answer: "EDGEHUB", why: "The AI brand comes first, but it is only a subdomain. The owner is edgehub.example, not the AI supplier." },
          { id: "c3", clue: "voxnotes.palletline.example", answer: "PALLETLINE", why: "palletline.example owns it. voxnotes is a label on its ordering site, nothing to do with the meeting-notes tool." },
          { id: "c4", clue: "static.cdn.voxnote.example", answer: "VOXNOTE", why: "Two subdomains, one owner: voxnote.example, the meeting-notes AI. A watch list holds this, not every name with the letters in it." },
        ],
        lesson: "Judge a DNS hit by its registered domain. A familiar word anywhere else in the name proves nothing about who you were talking to.",
        fieldNote: "In a SIEM, split the query name on dots and keep the last two labels (or use a public suffix list for endings like co.uk). Watch lists should hold registered domains or exact names.",
      },
      {
        kind: "spotdiff",
        title: "Two Versions of the Watch Rule",
        teaches: "Spotting the changes that turn an exact DNS watch rule into one that fires on unrelated names: matching on a substring instead of the registered domain. It practices the matching caution in the DNS section of the second reading. On the job this is how an analyst reviews a rule after it starts to misfire.",
        hints: [
          "Compare the field modifier line first: there is a difference between a name ending in a domain and a name containing some letters.",
          "Then read the values. A short fragment matches far more names than a full registered domain does.",
        ],
        primer: {
          title: "Exact list or substring",
          points: [
            "A good rule matches the registered domain, or an exact list of names.",
            "A substring rule fires on any name that happens to contain the letters, whoever owns it.",
            "Severity or a time window changes how loud a rule is, not what it matches.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "`query|contains: 'ink'` fires on inkwell.example, and also on pinkfreight.example and blinkcam.example.",
              "`query|endswith: '.inkwell.example'` fires only on inkwell's own names.",
            ],
          },
        },
        prompt: "Someone shortened Northwick's DNS watch rule last month. The left copy is the reviewed version. Tap every line in the edited copy that makes it fire on names no AI supplier owns.",
        goodTitle: "Reviewed rule (September)",
        suspectTitle: "Edited rule (October)",
        good: [
          "title: DNS lookup of an unsanctioned AI service",
          "description: Watched suppliers, matched on their own domains",
          "logsource:",
          "  category: dns",
          "detection:",
          "  selection:",
          "    query|endswith:",
          "      - '.sheetsage.example'",
          "      - '.voxnote.example'",
          "      - '.tidyprompt.example'",
          "  condition: selection",
          "level: low",
        ],
        suspect: [
          "title: DNS lookup of an unsanctioned AI service",
          "description: Watched suppliers, shorter list",
          "logsource:",
          "  category: dns",
          "detection:",
          "  selection:",
          "    query|contains:",
          "      - 'sage'",
          "      - '.voxnote.example'",
          "      - 'prompt'",
          "  condition: selection",
          "level: medium",
        ],
        diffs: [
          { line: 6, why: "contains matches the letters anywhere in the name. endswith tied each value to the end of the name, where the owner is." },
          { line: 7, why: "'sage' is in usage, message and massage: any name containing them now fires, whoever owns it." },
          { line: 9, why: "'prompt' fires on promptpay, promptfreight and every other name with those letters, not on one supplier." },
        ],
        decoys: [
          { line: 1, why: "A description is a note for people. It changes nothing the rule matches." },
          { line: 11, why: "level changes how loud the alert is, not which names it fires on." },
        ],
        lesson: "A watch rule should name owners, not letters. Match on the end of the name or on the registered domain, and keep full domains in the list. A substring rule will misfire, and every misfire teaches people to ignore it.",
        hud: "Tap the lines that make the edited rule fire on names no AI supplier owns",
        sameLine: "That line is the same in both versions.",
        winTitle: "Every widening change found",
        fieldNote: "Sigma rules like this compile into the SIEM's own query language. After a fix, run the rule over the last 30 days of resolver logs and read what it would have matched before you deploy it.",
      },
    ],

    // ── Reading 3: inventory and decision ──
    "shai-r3": [
      {
        kind: "worksheet",
        title: "Who Received the Most?",
        teaches: "Ranking AI services by the data Northwick sent them: the sum of request sizes, with the approved tool set apart and response size ignored. It practices the attribute step of the third reading. On the job it decides which tool goes to the top of the inventory review.",
        hints: [
          "Decide first which column is data that left Northwick and which is data that came back.",
          "Set the approved tool aside before you rank anything else; it is not shadow use however large its number.",
        ],
        primer: {
          title: "Rank by what left",
          points: [
            "Data that left is the **sum of requestsize**. The sum of responsesize is what came back, mostly pages and downloads.",
            "Many POST requests with little data are typed prompts. Few POSTs with a lot of data are files.",
            "The approved tool belongs in the inventory too, but it is not a shadow AI finding.",
          ],
          example: {
            label: "Worked example (made-up summary)",
            lines: [
              "host A: requestsize 2 MB, responsesize 90 MB. host B: requestsize 15 MB, responsesize 1 MB.",
              "B received more data from the company. A mostly sent data back.",
            ],
          },
        },
        prompt: "Lennox shares October's summary for the AI and ML Applications category. Work out each answer from the table.",
        caption: "Zscaler summary · AI and ML Applications · October 2026 · approved tool: assist.loadwise.example",
        columns: ["hostname", "users", "POST requests", "sum of requestsize", "sum of responsesize"],
        rows: [
          ["assist.loadwise.example", "9", "352", "81,200,000", "27,400,000"],
          ["translate.lingoport.example", "6", "233", "31,900,000", "3,100,000"],
          ["app.sheetsage.example", "2", "41", "22,600,000", "7,900,000"],
          ["chat.tidyprompt.example", "5", "702", "9,800,000", "96,300,000"],
          ["write.copyloom.example", "3", "64", "5,600,000", "410,000"],
          ["news.promptdigest.example", "31", "0", "280,000", "154,000,000"],
        ],
        questions: [
          { id: "w1", q: "Which host sent the most data to Northwick devices? Type the hostname.", hint: "Data coming back is the response column.", answer: ["news.promptdigest.example"], why: "154 MB came back from the news site, with no POSTs at all: reading, not uploading." },
          { id: "w2", q: "Leave the approved tool out. Which host took in the most data from Northwick devices? Type the hostname.", hint: "Data that left is the request column. Skip the first row.", answer: ["translate.lingoport.example"], why: "31.9 MB sent by six people. That is the top unsanctioned entry for October." },
          { id: "w3", q: "How many hosts other than the approved tool received more than 5,000,000 bytes?", hint: "Count request sums above five million, first row excluded.", answer: ["4"], why: "lingoport, sheetsage, tidyprompt and copyloom. The news site received only 280,000 bytes." },
          { id: "w4", q: "chat.tidyprompt.example has the most POST requests. Roughly how many bytes per POST is that? Type the nearest thousand.", hint: "Divide its request sum by its POST count.", answer: ["14000", "14,000"], why: "9,800,000 / 702 is about 14,000 bytes: short typed prompts, not files. Many POSTs do not mean much data." },
        ],
        fieldNote: "In Zscaler this summary comes from Web Insights grouped by URL and summed on Request Size. In a SIEM: filter the category, then summarize sum(requestsize) by hostname and sort descending, with the approved host excluded. Northwick's 2025 SaaS clean-up ran the same cycle for file-sharing apps: discover, attribute, assess, decide, enforce and replace, review each quarter.",
      },
      {
        kind: "sort",
        title: "Sanction, Limit or Block",
        teaches: "Giving each AI tool one decision, sanction, allow with limits or block, from what the review and the attribution found, and pairing a block with a replacement when people relied on the tool. It practices the decision and people-first sections of the third reading. On the job these are the statuses an inventory entry carries.",
        hints: [
          "For each tool ask two things: did the supplier pass review, and is there a real business need?",
          "If people rely on a tool that must go, the block only works with an approved tool to move to. Reading-only sites can stay with controls on uploads.",
        ],
        primer: {
          title: "Three decisions",
          points: [
            "**Sanction:** the supplier passes review and the need is real. Buy company accounts and add a tenant restriction where the service supports one.",
            "**Allow with limits:** people may read, but uploads are controlled, for example with a caution page.",
            "**Block:** the supplier fails review or there is no need. If people relied on the tool, give them the approved replacement with the block.",
            "Decide only once you know who uses the tool, what they send, and what the review found.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A design team uses an image tool daily; the supplier passes review: sanction it and buy seats.",
              "A tool with no supplier terms and one curious user: block it, nobody needs a replacement.",
            ],
          },
        },
        prompt: "Friday. Lennox lays out this week's tools with what the reviews found. Put each in the decision it should get.",
        buckets: [
          { id: "sanction", label: "Sanction" },
          { id: "limit", label: "Allow with limits" },
          { id: "block", label: "Block" },
        ],
        items: [
          { id: "t1", text: "Lingoport Translate: Legal and Customer Service use it daily for customs letters. The supplier passes review and offers company accounts with a tenant header.", bucket: "sanction", why: "Real need, a supplier that passes, and a way to enforce company accounts. Sanction it, buy accounts, add the restriction." },
          { id: "t2", text: "news.promptdigest.example: an AI news site 31 people read. No uploads, no sign-in.", bucket: "limit", why: "Reading is harmless and useful. Allow it, with a caution page in front of any upload." },
          { id: "t3", text: "SheetSage: two Finance analysts tried it twice this month. The supplier keeps uploaded files to train its models and fails review. Formula help is already covered by the company template library and the spreadsheet course.", bucket: "block", why: "The supplier fails and there is no habit to replace: block it, and point the two analysts to the template library and the course they already have." },
          { id: "t4", text: "VoxNote: one person in Sales installed the app and extension. The supplier fails review, and the Sales manager says the team does not need it.", bucket: "block", why: "Fails review and no need: block the app, the extension and the connected app grant. With no reliance there is no replacement to arrange." },
          { id: "t5", text: "A coding help site: IT staff read its answers; its paste box sits behind a caution page. The supplier review is still open.", bucket: "limit", why: "Reading continues while the review finishes; uploads stay controlled. Revisit the decision when the review closes." },
          { id: "t6", text: "A route-planning assistant from a freight partner: Dispatch needs it for multi-drop runs, it passes review, and the contract includes a company workspace.", bucket: "sanction", why: "Passes review and meets a real operational need. Sanction it and put it in the inventory with an owner and a review date." },
        ],
        fieldNote: "In Defender for Cloud Apps the decision is the app's tag: Sanctioned or Unsanctioned. The tag alone blocks nothing; with Defender for Endpoint or a Zscaler integration connected it becomes a block, so treat tagging as a change.",
      },
    ],
  },
};

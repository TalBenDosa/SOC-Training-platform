import type { RoomExperience } from "./types";

// "Operation Late Hours" for the "enterprise-ai-anomalous-use" room.
// Script: docs/campaign/114-enterprise-ai-anomalous-use.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept:
// r1 q1 | ac1 f1 ac2 m1 | r2 la1 | ac3 q2 r3 q3 o1 (boss). The room puts its first two verdicts right
// after the first reading, so the day shift is its own station; the boss opens with the night session
// and closes with the rare events and the procedure, as the readings tell them.
//
// The room's own world: Calder & Rowe, the law firm of the readings, and its Claude Enterprise audit feed.
// The readings name no lead, so the handler is Gwendolen Tregarthen, Security Operations Lead at the firm
// (first and last name unused elsewhere). Imogen Hartley and Tobias Rennick belong to the graded tasks
// and never appear in a lab.
// Signature mechanic: anomalous is not malicious. Every lab asks whether an odd number belongs to a
// person, a peer group, an app or an intruder, and the decisive lab (Six Accounts, One Intruder) has
// the learner strike out innocent anomalies until only the account that is odd on every question at
// once, with a benign check that failed, is left.
// Game mix: deduce + duel + rush, plus worksheet, queue, sort, reader, trace and match (field work).
// Lab data differs from the graded tasks. The rush sorts person-caused and app-written records on
// project, file and artifact types, Entra and Exchange rows; claude_chat_created, claude_chat_viewed,
// sso_login_initiated and compliance_api_accessed are never cards (q1). The queue holds a browser
// version bump, an approved precedent load and a leaver's account; never viewed records counted by a
// rule, never a partner's phone call (ac1, ac2). The worksheet works uploads of an Employment paralegal
// in October to a ratio of 3.5 that does not fire; the graded flag works chats in November to 4.5 (f1).
// The sort files other observations (user agent, country, bank holiday, uploads, sharing, file IDs, a
// feature rollout) under the four questions; none of m1's left-hand items appear (m1). The reader is a
// failed sign-in from an anonymous network, managed laptop rows and a home sign-in that shows
// unfamiliarFeatures with its meaning in a note, never asked (la1). The trace joins a Real Estate
// associate's session that lands on the Leeds office line, not the VPN; the graded addresses
// 203.0.113.77, 198.51.100.61 and 203.0.113.140 fall in no listed range and are never named (ac3, q2,
// q3). The deduce's intruder differs in form from ac3: odd hours, a personal Mac, refused files and a
// travel claim contradicted by a line manager; no project breadth, no deletions (ac3). The duel covers
// exports, keys, network limits, retention and integrations, never a compliance feed read (q3). The
// match takes apart a rule on uploads; the six-step order appears only as labeled data in the queue's
// fieldNote, never asked (o1).

export const ENTERPRISE_AI_ANOMALOUS_USE: RoomExperience = {
  roomId: "enterprise-ai-anomalous-use",
  codename: "Operation Late Hours",
  theme: "latehours",
  handler: { name: "Gwendolen Tregarthen", role: "Security Operations Lead, Calder & Rowe" },
  briefing: [
    "Calder & Rowe. Three hundred lawyers and paralegals, and every one of them asks the firm's AI assistant about client documents all day long.",
    "The assistant's audit feed flows into the SIEM, and the volume rules fire whenever someone works harder than usual.",
    "Most of those alerts are deadlines, phone apps and new laptops. One of them, sooner or later, is somebody else in the session.",
    "Gwendolen Tregarthen wants an analyst who can tell an odd day from an intruder, and say why.",
  ],
  mission: "Learn which records a person causes, measure a day against a baseline and a peer group, give each alert the right verdict, read the sign-in behind a session, spot the search-engine pattern, and review the rare events that need no baseline.",
  estimate: "~50 min",
  look: { primary: "#fcd34d", secondary: "#93c5fd", warn: "#f43f5e" },
  scene: "facilitylatehours",
  layout: "facility",
  stations: [
    {
      id: "baseline",
      label: "Normal First",
      topic: "Anomalous is not malicious · the four questions · events a person causes · median and peer group",
      tagline: "What an ordinary day looks like",
      building: "archive",
      taskIds: ["aianu-r1", "aianu-q1"],
    },
    {
      id: "dayshift",
      label: "The Day Shift",
      topic: "The ratio to the median · false positive, benign true positive and true positive · a shared cause",
      tagline: "Two alerts before the office closes",
      building: "office",
      taskIds: ["aianu-ac1", "aianu-f1", "aianu-ac2", "aianu-m1"],
    },
    {
      id: "signin",
      label: "Who Signed In",
      topic: "Two logs, one session · the Entra sign-in row · joining on actor.user_id · the firm's known ranges",
      tagline: "The other half of every session",
      building: "reception",
      taskIds: ["aianu-r2", "aianu-la1"],
    },
    {
      id: "latehours",
      label: "Late Hours",
      topic: "The search-engine pattern · benign explanations · rare and powerful events · what a rule needs · the order of work",
      tagline: "Somebody is still working",
      building: "control",
      taskIds: ["aianu-ac3", "aianu-q2", "aianu-r3", "aianu-q3", "aianu-o1"],
      boss: true,
    },
  ],
  personas: {
    "aianu-q1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "Before we tune anything, tell me what the rule should be counting." },
    "aianu-ac1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "First alert of the day, and the office is still dark. Work it through." },
    "aianu-f1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "The rule changed and it fired again. I want the number it used." },
    "aianu-ac2": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "A busy afternoon on one account. Give me your verdict and your reasons." },
    "aianu-m1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "Four questions you ask every time. Show me where each answer comes from." },
    "aianu-la1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "A sign-in landed after the office emptied. Read me the row, field by field." },
    "aianu-ac3": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "Here is what that session did next. Your call." },
    "aianu-q2": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "New morning, a new address on another account. Where do you start?" },
    "aianu-q3": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "A week on, something read our compliance data at two in the morning." },
    "aianu-o1": { name: "Gwendolen Tregarthen", role: "Security Operations Lead", line: "Walk me through the procedure in the order you would really work it." },
  },
  briefings: {
    // ── Reading 1: baselines, peers and the records a person causes ──
    "aianu-r1": [
      {
        kind: "rush",
        title: "Person or App?",
        teaches: "Telling records a person causes directly from records an app writes on its own, the first step of any volume baseline. It practices the reading's section on counting events a person causes. On the job it decides which event type a behavioral rule may count.",
        hints: [
          "Ask whether someone had to choose to do it: pick a file, open a matter, send a message, type a password. If yes, a person caused it.",
          "Types ending in _viewed are written when an app loads content, often in the background. A non-interactive sign-in or a folder sync is the client working on its own, too.",
        ],
        primer: {
          title: "Who wrote the record?",
          points: [
            "A **person-caused** record exists because someone decided to act: an upload, a new project, a share, an interactive sign-in.",
            "An **app-written** record exists because software did its job: a page load, a background refresh, a token renewal, a mailbox sync.",
            "In the Claude feed, every type ending in **_viewed** is written each time an app loads the content, and repeated loads are not deduplicated.",
            "Only person-caused records make a fair daily count. App-written ones follow the device, not the human.",
          ],
          example: {
            label: "Worked example (a different system)",
            lines: [
              "A badge reader logs **door_opened** when someone swipes: a person did that.",
              "It also logs **heartbeat** every minute whether anyone is there: the reader did that. Count swipes, never heartbeats.",
            ],
          },
        },
        prompt: "Gwendolen's warm-up for every new analyst. Each card is one record from Calder & Rowe's logs. Call it fast: did a person cause it directly, or did an app write it on its own? Wrong calls explain themselves.",
        seconds: 80,
        target: 10,
        trueLabel: "A person did it",
        falseLabel: "An app did it",
        cards: [
          { id: "c1", text: "claude_file_uploaded · a paralegal adds a signed lease to a project", answer: true, why: "An upload happens only when someone picks a file. It is a fair thing to count." },
          { id: "c2", text: "claude_project_viewed · the desktop app reopens after a restart", answer: false, why: "The app loaded the project on start-up. A viewed record follows the app, not a decision." },
          { id: "c3", text: "claude_file_viewed · 30 rows in two minutes as the web app loads one project", answer: false, why: "One page load can write a row for every file it fetches. Thirty rows, no thirty decisions." },
          { id: "c4", text: "claude_project_created · an associate opens a project for a new matter", answer: true, why: "Creating a project is a deliberate act by a signed-in person." },
          { id: "c5", text: "Entra sign-in · IsInteractive false · the desktop app renews its token", answer: false, why: "A non-interactive sign-in is the client renewing access in the background. Nobody typed a password." },
          { id: "c6", text: "Entra sign-in · IsInteractive true · password and a phone prompt", answer: true, why: "Interactive means the user supplied a password or an MFA (multi-factor authentication) response. A person was there." },
          { id: "c7", text: "claude_artifact_viewed · the phone app refreshes at 06:10 while its owner sleeps", answer: false, why: "Mobile apps load content in the background. The hour says more about the phone than about the person." },
          { id: "c8", text: "claude_file_deleted · actor.type user_actor · a trainee removes an old draft", answer: true, why: "A user_actor deleting a file is a signed-in person acting." },
          { id: "c9", text: "claude_project_sharing_updated · a partner shares a project with two associates", answer: true, why: "Changing who can see a project is a choice someone makes." },
          { id: "c10", text: "claude_project_viewed · the same project four times in a minute, web and phone together", answer: false, why: "Each app loads on its own schedule and repeated loads are not deduplicated, so one look can become four rows." },
          { id: "c11", text: "Exchange MailItemsAccessed · MailAccessType Sync · Outlook downloads a folder", answer: false, why: "Sync means a mail client downloaded a folder in bulk. It says nothing about which messages a person read." },
          { id: "c12", text: "Exchange Send · a secretary sends a bundle to counsel", answer: true, why: "Sending a message is a person's act, recorded once per message." },
          { id: "c13", text: "claude_artifact_viewed · the web app reloads a project after the Wi-Fi drops", answer: false, why: "A reconnect makes the app fetch everything again. Nothing new was decided." },
          { id: "c14", text: "claude_user_role_updated · an administrator promotes a user to admin", answer: true, why: "A role change is a deliberate act by a signed-in administrator, and a rare one worth reviewing." },
        ],
        lesson: "Count what a person decides to do. Records an app writes on load, on refresh or on sync follow the device and its schedule, so a rule that counts them measures the phone, not the paralegal.",
        fieldNote: "In the Compliance API Activity Feed the type field holds these names. Write down, in each volume rule's description, the exact person-caused types it counts, so whoever triages an alert can check the count against that list.",
      },
    ],

    // ── Drill before the first graded verdict ──
    "aianu-ac1": [
      {
        kind: "queue",
        title: "Three Alerts, Three Verdicts",
        teaches: "Separating three outcomes of an anomaly rule: a false positive where the rule misfired, a benign true positive that is real and authorized, and a true positive to escalate. It practices the three verdicts at the end of the first reading. On the job the label decides whether a rule gets fixed, an alert gets closed, or someone gets called.",
        hints: [
          "First ask whether the rule caught what it was built to catch. Read the rule's logic in the context line, then compare it with the fields.",
          "If the rule did its job, the question becomes authorization. Use Verify with IT: a named owner and a record make it authorized, a missing owner does not.",
        ],
        primer: {
          title: "Three labels, three meanings",
          points: [
            "**False positive**: the rule fired on something it was never meant to catch. The rule is at fault and needs fixing.",
            "**Benign true positive**: the rule caught exactly what it targets, and the activity is real and authorized. Close it, note why, keep the rule.",
            "**True positive**: the rule caught what it targets and nobody authorized it. Escalate.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: printing over 200 pages. It fires for a records clerk printing an approved archive box: benign true positive.",
              "It fires because a stuck printer resent one job ten times: false positive, nobody printed 200 pages.",
            ],
          },
        },
        prompt: "Monday's queue at Calder & Rowe holds three alerts from three different assistant rules. Open each one, read the fields and the context, then close or escalate it the way Gwendolen would.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, fix the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "09:12", severity: "Low", rule: "AI-DEV-01 New client for account", entity: "rafferty.kerrow@calderrowe.example",
            fields: [
              { k: "type", v: "claude_file_uploaded" },
              { k: "actor.ip_address", v: "198.51.100.25 (London office line)" },
              { k: "actor.user_agent today", v: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0" },
              { k: "actor.user_agent, last 30 days", v: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0" },
              { k: "Entra DeviceDetail.deviceId", v: "same firm laptop as every day this month" },
            ],
            context: "The rule raises an alert when actor.user_agent differs in any character from every string the account used in 30 days. The firm's browsers updated themselves over the weekend.",
            answer: "fp",
            why: "Only the version number changed, on the same laptop, from the same office line. The rule was built to catch a new device and fired on a browser update, so it misfired. False positive: compare the device or the browser family, not the whole string.",
          },
          {
            id: "a2", time: "11:40", severity: "Medium", rule: "AI-UPL-01 Bulk uploads", entity: "cosima.treharne@calderrowe.example",
            fields: [
              { k: "type", v: "claude_file_uploaded" },
              { k: "Count, 10:15 to 11:40", v: "220 (median 6 per day)" },
              { k: "claude_project_id", v: "one project, Precedents 2027, created on Friday" },
              { k: "actor.ip_address", v: "198.51.100.25 (London office line)" },
              { k: "Device", v: "firm laptop, managed and compliant" },
              { k: "Peers", v: "the other two knowledge lawyers are on leave" },
            ],
            context: "Cosima Treharne is a knowledge lawyer: the team that keeps the firm's model documents. The rule did what it says: one account uploaded far more than its median.",
            verify: { result: "confirmed", message: "Head of Knowledge: Cosima is loading the firm's precedent bank into the new project this week under change record CHG-2291, approved on 6 November." },
            answer: "btp",
            why: "The volume is real, so the rule did its job. The upload is also authorized: a named owner and an approved change record, from the usual line and device. Benign true positive: note CHG-2291 on the alert and leave the rule alone.",
          },
          {
            id: "a3", time: "19:44", severity: "High", rule: "AI-LVR-01 Activity by a leaver", entity: "jasper.ollerton@calderrowe.example",
            fields: [
              { k: "type", v: "claude_chat_created (18 records)" },
              { k: "Window", v: "19:31 to 19:44 UTC" },
              { k: "actor.ip_address", v: "203.0.113.150 (not a firm range)" },
              { k: "Device", v: "unmanaged, no device ID" },
              { k: "HR status", v: "leaver, last day Friday 13 November" },
            ],
            context: "Jasper Ollerton was a trainee in the Banking group. The account should have been disabled when the contract ended.",
            verify: { result: "unverified", message: "HR and the Banking practice manager: nobody approved continued access after Friday, and the trainee has no matter at the firm." },
            answer: "esc",
            why: "The rule caught exactly what it targets, and nothing authorizes it: a former trainee's account, from an outside address and an unknown device. True positive. Escalate so the account and its sessions are shut, and ask what the chats touched.",
          },
        ],
        fieldNote: "In Microsoft Sentinel the verdict is the incident's Classification: True positive, Benign positive or False positive. Benign positive is the portal's name for a benign true positive, and the reason goes in the closing comment. Calder & Rowe's runbook card for these alerts reads: 1 rule and baseline, 2 own baseline and peers, 3 sign-in context, 4 breadth and clean-up, 5 benign explanations by phone, 6 verdict and escalation.",
      },
    ],

    // ── Drill before the graded ratio ──
    "aianu-f1": [
      {
        kind: "worksheet",
        title: "Median, Ratio, Verdict",
        teaches: "Building a personal baseline from daily counts with the median, then turning today into a ratio the way the firm's rule does. It practices the middle of the first reading on another account and month. On the job it is the first sum you do when a volume alert opens.",
        hints: [
          "Use only the column a person causes. Write the nine earlier days in order, smallest first, and the middle one is the baseline.",
          "The ratio is today's count divided by that baseline. Then compare the ratio with the firm's threshold of 4.",
        ],
        primer: {
          title: "Median, then ratio",
          points: [
            "The **median** is the middle value once the days are sorted. With nine days it is the fifth.",
            "One extreme day pulls an average up but barely moves the median, which is why baselines use it.",
            "**Ratio** = today's count ÷ the account's own median. Near 1 is an ordinary day.",
          ],
          example: {
            label: "Worked example (five days, another account)",
            lines: [
              "Days: 3, 20, 4, 5, 4. Sorted: 3, 4, 4, 5, 20. Median: **4**. The average would be 7.2.",
              "Today 10. Ratio 10 ÷ 4 = **2.5**.",
            ],
          },
        },
        prompt: "Delphine Quenby, an Employment paralegal, comes up on Gwendolen's weekly baseline review. Work her numbers from the table and answer each question.",
        caption: "Delphine Quenby · records per working day · nine working days, then today up to 15:00 UTC",
        columns: ["day", "claude_file_uploaded", "claude_file_viewed"],
        rows: [
          ["Tue 13 Oct", "7", "118"],
          ["Wed 14 Oct", "9", "64"],
          ["Thu 15 Oct", "31", "402"],
          ["Fri 16 Oct", "6", "71"],
          ["Mon 19 Oct", "8", "150"],
          ["Tue 20 Oct", "10", "93"],
          ["Wed 21 Oct", "7", "88"],
          ["Thu 22 Oct", "8", "176"],
          ["Fri 23 Oct", "9", "59"],
          ["Mon 26 Oct (today)", "28", "311"],
        ],
        questions: [
          { id: "q1", q: "What is her median of uploads per working day over the nine earlier days?", hint: "Sort the nine upload counts and take the fifth.", answer: ["8"], why: "Sorted: 6, 7, 7, 8, 8, 9, 9, 10, 31. The fifth value is 8. The viewed column is not used: an app writes those." },
          { id: "q2", q: "What is today's ratio? Type it as a number.", hint: "Divide today's upload count by the median.", answer: ["3.5"], why: "28 ÷ 8 = 3.5." },
          { id: "q3", q: "Does the firm's rule, which fires at a ratio of 4 or more, fire today? Type yes or no.", hint: "Compare your ratio with the threshold.", answer: ["no"], why: "3.5 is below 4. A busy day, but under the line the firm chose." },
          { id: "q4", q: "The average of the nine days is about 10.6, well above most of them. Which day pulls it up? Type the day as shown.", hint: "Look for the one count far from the others.", answer: ["Thu 15 Oct", "15 Oct"], why: "31 uploads on one day lifts the average by more than two, while the median stays at 8. That is why the baseline uses the median." },
        ],
        fieldNote: "In a SIEM this is a summarize by day and account, then percentile(count, 50) over the baseline window. Keep the window to working days, or weekends drag the median down and every Monday looks anomalous.",
      },
    ],

    // ── Drill before the graded matching: the four questions and a shared cause ──
    "aianu-m1": [
      {
        kind: "sort",
        title: "Which Question Does It Answer?",
        teaches: "Filing each observation under the question it answers about an account (from where, when, how much, what kind) and spotting the one that points to a shared cause instead. It practices the four questions and the peer group of the first reading on other observations. On the job it is how you write up an alert so the next analyst sees what is odd.",
        hints: [
          "Look for the field each observation comes from: an address or client string, a timestamp, a count, or a type or target.",
          "One observation is about a whole group of accounts, not one person. A group that moves together usually has one reason behind it.",
        ],
        primer: {
          title: "Four questions, plus the peers",
          points: [
            "**From where**: actor.ip_address and actor.user_agent, the network and the client.",
            "**When**: created_at, the hour and the weekday.",
            "**How much**: the count of one person-caused type, against the account's median.",
            "**What kind**: the type of action and its target, such as a project or a file.",
            "When the peer group's median rises with the account, look for a **shared cause**: a deadline or a rollout.",
          ],
          example: {
            label: "Worked example (a door badge system)",
            lines: [
              "A badge used at the Glasgow door: from where. Used at 04:00: when. Forty swipes instead of six: how much. The server room door: what kind.",
              "Every badge on the floor swipes more on the day a door breaks: a shared cause.",
            ],
          },
        },
        prompt: "Gwendolen keeps a column per question on every alert write-up. File each observation from this week's alerts under the question it answers.",
        buckets: [
          { id: "where", label: "From where" },
          { id: "when", label: "When" },
          { id: "much", label: "How much" },
          { id: "kind", label: "What kind" },
          { id: "shared", label: "A shared cause" },
        ],
        items: [
          { id: "i1", text: "actor.user_agent shows a Linux browser; this account has only ever used Windows", bucket: "where", why: "The client string describes where the session runs from: a different machine." },
          { id: "i2", text: "Entra Location reads IE for an account seen only in GB", bucket: "where", why: "A new country is a from-where answer, joined from the sign-in log." },
          { id: "i3", text: "created_at falls on a bank holiday Monday at 06:40", bucket: "when", why: "The hour and the day are the when question." },
          { id: "i4", text: "claude_file_uploaded 41 today against a median of 5", bucket: "much", why: "A person-caused count against the account's own median is the how-much question." },
          { id: "i5", text: "claude_project_sharing_updated, a type this paralegal has never produced", bucket: "kind", why: "A new kind of action, not more of the usual one." },
          { id: "i6", text: "claude_file_id values from a matter this account was never staffed on", bucket: "kind", why: "The target of the action is unusual for this person." },
          { id: "i7", text: "The Employment paralegals' upload median doubles on the day a new upload feature is switched on", bucket: "shared", why: "The whole peer group moved at once. Look for the rollout, not at one account." },
        ],
        fieldNote: "Many SOCs write these four questions as headings in the alert's closing comment, with the usual value beside the observed one under each. A peer-group chart next to the account's own line shows at a glance whether the group moved too.",
      },
    ],

    // ── Reading 2: sign-in context and joining the two logs ──
    "aianu-r2": [
      {
        kind: "reader",
        title: "Read the Sign-in Rows",
        teaches: "Reading Entra ID sign-in rows field by field: the outcome, whether a person was present, the risk detection, and whether the device is a firm laptop. It practices the sign-in table of the second reading on another account. On the job it is how you learn how a session began before you judge what it did.",
        hints: [
          "The outcome lives in one numeric column: 0 is the only value that means it worked. IsInteractive tells you whether someone typed.",
          "A firm laptop shows a device ID and true in both device columns. The risk detection is in the last column, as a list.",
        ],
        primer: {
          title: "Five things to read on every sign-in",
          points: [
            "`ResultType`: **0** is success. Any other code is a failure, and a failed sign-in opens no session.",
            "`IsInteractive`: **true** means a password or MFA response was given. False means a client renewed its access on its own.",
            "`DeviceDetail.deviceId`, `isManaged`, `isCompliant`: a firm device has an ID and both flags true.",
            "`RiskEventTypes_V2`: the risk detections attached to the sign-in. Each detection has its own name.",
            "`AutonomousSystemNumber` and `Location`: which network operator and which country the address belongs to.",
          ],
          example: {
            label: "Worked example (a different user)",
            lines: [
              "`ResultType 50126, IsInteractive true, deviceId empty`: someone typed a wrong password on an unknown device. No session.",
              "`ResultType 0, IsInteractive false, deviceId set`: the user's own laptop quietly renewed its token.",
            ],
          },
        },
        prompt: "Monday 9 November. Ambrose Fennimore, a Banking associate, had five sign-ins to the firm's Claude application in one day. Gwendolen exported them. Read the rows, then answer each objective from the rows themselves.",
        source: "SigninLogs + AADNonInteractiveUserSignInLogs · AppDisplayName Claude · ambrose.fennimore@calderrowe.example · 9 Nov 2026 (UTC)",
        header: ["TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber, Location, DeviceDetail.deviceId, DeviceDetail.isManaged, DeviceDetail.isCompliant, ResultType, IsInteractive, RiskEventTypes_V2"],
        lines: [
          '2026-11-09T07:52:14Z, ambrose.fennimore@calderrowe.example, 198.51.100.240, 64502, SE, , false, false, 50126, true, ["anonymizedIPAddress"]',
          '2026-11-09T07:52:39Z, ambrose.fennimore@calderrowe.example, 198.51.100.240, 64502, SE, , false, false, 50126, true, ["anonymizedIPAddress"]',
          "2026-11-09T08:31:05Z, ambrose.fennimore@calderrowe.example, 198.51.100.25, 64510, GB, 6b1f0c2e-93a4-4d7e-b815-2f9e0d47c3a1, true, true, 0, true, []",
          "2026-11-09T09:31:05Z, ambrose.fennimore@calderrowe.example, 198.51.100.25, 64510, GB, 6b1f0c2e-93a4-4d7e-b815-2f9e0d47c3a1, true, true, 0, false, []",
          '2026-11-09T19:12:40Z, ambrose.fennimore@calderrowe.example, 198.51.100.166, 64506, GB, 6b1f0c2e-93a4-4d7e-b815-2f9e0d47c3a1, true, true, 0, true, ["unfamiliarFeatures"]',
        ],
        notes: {
          0: "A failed attempt: ResultType 50126 means a wrong user name or password. No session was opened.",
          1: "The second failed attempt, 25 seconds later, from the same address and the same unknown device.",
          3: "A success, but IsInteractive is false: the laptop renewed its token exactly one hour after the office sign-in. Nobody typed anything.",
          4: "A success from home with unfamiliarFeatures: the sign-in had properties this user has not shown before, such as IP, ASN, location, device or browser. His home line moved to a new provider this week, so the address and the operator are new to him. The device is still his firm laptop.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 2, match: ", 50126, ", task: "How many of the four attempts failed?", hint: "Count the rows whose outcome code is not 0.", why: "Two rows carry 50126, a wrong password. Neither opened a session, so neither can have touched a document." },
          { id: "o2", type: "line", answer: [2], task: "Tap the row where Ambrose signed in himself at the office and it worked.", hint: "You need a success and a person present.", why: "ResultType 0 and IsInteractive true: a password or MFA response was given and accepted." },
          { id: "o3", type: "value", answer: ["anonymizedIPAddress"], task: "Type the risk detection Entra attached to the failed attempts.", hint: "Read the last column of the first two rows.", why: "That detection means the address belongs to an anonymous network, such as Tor or an anonymous VPN. Someone hid where the attempts came from." },
          { id: "o4", type: "line", answer: [2, 3, 4], task: "Tap a row that came from his firm laptop.", hint: "Look for a device ID and true in both device columns.", why: "The three later rows carry the same device ID with isManaged and isCompliant true. The failed rows carry no device ID at all." },
        ],
        lesson: "Read the outcome first, then whether a person was there, then the device, then the risk. Here someone on an anonymous network tried Ambrose's password twice and failed, and Ambrose then signed in normally from the office on his laptop, and later from home on the same laptop. No session to investigate, but a password worth resetting.",
        fieldNote: "In Microsoft Sentinel these rows are in SigninLogs (interactive) and AADNonInteractiveUserSignInLogs (non-interactive). Failed attempts from an anonymous network with no success after them lead to a password reset and a check for the same address against other accounts.",
      },
      {
        kind: "trace",
        title: "From Sign-in to Session to Network",
        teaches: "Joining the two logs of one session: the Entra sign-in, then the Claude activity by actor.user_id, then the address against the firm's own ranges. It practices the joining section and the first benign explanation of the second reading. On the job it is how you put one session together across three sources before you judge it.",
        hints: [
          "Step one wants a sign-in to the assistant that worked, so check both the application and the outcome code.",
          "In the activity feed, an address can be shared by many people. The user ID is the key. For the last step, work out which listed range the address falls inside.",
        ],
        primer: {
          title: "One session, three sources",
          points: [
            "The sign-in log says how the session began. The activity feed says what it did. Join them on the account and the time window.",
            "Inside the feed, use **actor.user_id**: it survives a change of email or display name.",
            "An address alone never names a person: an office line carries many colleagues at once.",
            "A range such as **/28** holds 16 addresses, **/29** holds 8 and **/30** holds 4, starting at the address written.",
          ],
          example: {
            label: "Worked example (another firm's register)",
            lines: [
              "Register: `10.40.8.64/29` is the Manchester office line, so it covers .64 to .71.",
              "An alert from 10.40.8.70 is that office. An alert from 10.40.8.72 is not.",
            ],
          },
        },
        prompt: "Thursday 12 November, 16:20. The new-address rule fires for Lavinia Coldridge, a Real Estate associate, who usually works from the London office. Gwendolen wants the whole session in three steps. Click the row that answers each step.",
        lead: "Lavinia Coldridge (Real Estate), a Claude session from a new address at about 16:05 UTC on 12 November",
        steps: [
          {
            id: "s1",
            ask: "Find the sign-in that opened her Claude session.",
            source: "SigninLogs (Entra ID)",
            columns: ["TimeGenerated", "UserPrincipalName", "AppDisplayName", "IPAddress", "ResultType"],
            rows: [
              ["16:03:48", "lavinia.coldridge@calderrowe.example", "Claude", "198.51.100.52", "50126"],
              ["16:04:10", "lavinia.coldridge@calderrowe.example", "Microsoft Teams", "198.51.100.52", "0"],
              ["16:05:02", "lavinia.coldridge@calderrowe.example", "Claude", "198.51.100.52", "0"],
              ["16:05:30", "petra.vossberg@calderrowe.example", "Claude", "198.51.100.52", "0"],
            ],
            answer: 2,
            why: "Her account, the Claude application, ResultType 0. The 16:03 row failed with a mistyped password, the 16:04 row opened Teams, not the assistant, and the last row is a colleague on the same address.",
            learned: "Claude sign-in at 16:05:02 from 198.51.100.52",
          },
          {
            id: "s2",
            ask: "Which record is the first thing that session did on purpose?",
            source: "Compliance API Activity Feed",
            columns: ["created_at", "actor.user_id", "actor.email_address", "actor.ip_address", "type"],
            rows: [
              ["11:42:09", "user_01Gx7LmQ2nVdR9wTb4HcKs8Z", "lavinia.coldridge@calderrowe.example", "198.51.100.25", "claude_chat_created"],
              ["16:05:41", "user_01Pc4RvN8xTdK2mWb6HsLj3Q", "petra.vossberg@calderrowe.example", "198.51.100.52", "claude_chat_created"],
              ["16:05:58", "user_01Gx7LmQ2nVdR9wTb4HcKs8Z", "lavinia.coldridge@calderrowe.example", "198.51.100.52", "claude_project_viewed"],
              ["16:06:12", "user_01Gx7LmQ2nVdR9wTb4HcKs8Z", "lavinia.coldridge@calderrowe.example", "198.51.100.52", "claude_chat_created"],
            ],
            answer: 3,
            why: "Her user ID, the new address, just after the sign-in, and a type a person causes. The 16:05:58 row is the app loading a project on open, the 11:42 row is her morning at the office, and the 16:05:41 row shares the address but belongs to another user ID.",
            learned: "user_01Gx7… created a chat at 16:06:12 from 198.51.100.52",
          },
          {
            id: "s3",
            ask: "Is 198.51.100.52 one of the firm's own networks? Pick the range it falls in.",
            source: "Calder & Rowe network register (IT)",
            columns: ["Range", "Owner", "Purpose"],
            rows: [
              ["198.51.100.24/30", "IT Networks", "London office internet line"],
              ["203.0.113.0/28", "Facilities", "Guest Wi-Fi, London office"],
              ["198.51.100.48/29", "IT Networks", "Leeds office internet line"],
              ["203.0.113.192/28", "IT Networks", "Data center outbound, servers only"],
            ],
            answer: 2,
            why: "A /29 starting at .48 covers .48 to .55, so .52 is the Leeds office line. The London line stops at .27, and the other two ranges are a different block. She is working from the Leeds office today, so the colleague on the same address in step one is ordinary too.",
            learned: "Leeds office line: a firm network",
          },
        ],
        fieldNote: "In KQL, join SigninLogs to the Claude feed on the email for the time window, then keep the Claude actor.user_id as the profile key, because the email can change and the user_id does not. Keep the network register as a watchlist so the address check is one lookup, not a phone call.",
      },
    ],

    // ── The decisive signal of the boss verdict, on other accounts ──
    "aianu-ac3": [
      {
        kind: "deduce",
        title: "Six Accounts, One Intruder",
        teaches: "Telling an innocent anomaly from a compromised account by counting how many of the four questions answer unusual at once and whether the benign explanation held. It practices the search-engine pattern and the benign explanations of the second reading. On the job this is the judgment behind every escalation for containment.",
        hints: [
          "For each row, count how many columns are unusual for that person. One odd column is a question, not a verdict.",
          "Then read the last column. A benign explanation counts only if someone who can confirm it did so, from outside the account in question.",
        ],
        primer: {
          title: "One deviation is a question",
          points: [
            "Ask the four questions of every account: **from where**, **when**, **how much**, **what kind**.",
            "Travel, the firm VPN and a new laptop each change one or two answers and leave the rest ordinary.",
            "An intruder changes many at once: an unknown network and device, odd hours, more activity than usual, and doors that refuse to open.",
            "Test the benign explanation with someone who can confirm it, outside the account. An auto-reply or an email from the account may be written by the intruder.",
          ],
          example: {
            label: "Worked example (a different system)",
            lines: [
              "A finance clerk logs in from Spain: the manager confirms the conference. One deviation, explained.",
              "Another clerk logs in at 04:00 from an unknown PC, runs every supplier report and is refused on payroll twice. The calendar shows a trip, but the manager says it was canceled. Many deviations, explanation failed.",
            ],
          },
        },
        prompt: "Gwendolen's review of the first week of November: six accounts set off the firm's anomaly rules. Five are innocent. Strike them out as the clues arrive, then name the account that is not its owner.",
        nameColumn: "Account",
        columns: ["Sign-in", "When (UK time)", "Device", "Chats vs median", "Access refused", "Benign check"],
        suspects: [
          { id: "s1", name: "Bram Hollinshead, Banking trainee", cells: ["Lisbon (PT), hotel network", "Tue 14:10", "Firm laptop, managed", "14 vs 11", "0", "Partner confirms a client visit in Lisbon"] },
          { id: "s2", name: "Petra Vossberg, Employment paralegal", cells: ["London office line", "Wed 09:30", "New firm laptop, enrolled Monday", "10 vs 10", "0", "IT ticket for a laptop swap"] },
          { id: "s3", name: "Silas Brightmore, Real Estate associate", cells: ["Firm VPN egress", "Thu 23:40", "Firm laptop, managed", "31 vs 7", "0", "Partner confirms a completion this week"] },
          { id: "s4", name: "Nell Ingleby, Banking paralegal", cells: ["Singapore (SG), network never seen", "Sun 03:20", "Personal Mac, unmanaged", "37 vs 9", "9 files", "Auto-reply claims a conference in Singapore; the line manager says the trip was canceled"] },
          { id: "s5", name: "Corin Tavistock, Private Client associate", cells: ["London office line", "Fri 17:50", "Firm laptop, managed", "8 vs 9", "3 files", "Practice manager confirms the matter closed and access was removed"] },
          { id: "s6", name: "Hester Pendleford, Corporate secretary", cells: ["Two failed attempts, anonymous network", "Mon 02:05", "None recorded", "0 vs 6", "0", "Password reset as a precaution"] },
        ],
        clues: [
          "One odd answer is a question, not a verdict. The account you want is unusual on several of the four questions at the same time.",
          "A sign-in that never succeeded opened no session, so it could not have read a single document.",
          "Every benign explanation went to someone who could confirm it. Only one of them collapsed.",
        ],
        culprit: "s4",
        why: "Nell Ingleby's account. A country and network never seen, the middle of a Sunday night, a personal Mac, four times the usual chats and nine refused files, all at once. The only explanation was an auto-reply, which anyone holding the mailbox can write, and the line manager contradicted it. That is a valid account in the wrong hands (MITRE ATT&CK T1078 Valid Accounts, then T1213 Data from Information Repositories). Silas is the near miss: late and busy, but on the firm laptop through the firm VPN, with a partner's confirmation. Corin's refusals belong to a closed matter, and Hester's attempts failed, so a password reset is enough.",
        fieldNote: "In a SIEM this judgment is an entity page: the account's sign-ins, devices and hours, counts against its median and peer group, and refusals on one screen. A true positive goes to containment: revoke sessions and reset credentials, then work out what the session read.",
      },
    ],

    // ── Reading 3: rare and powerful events, and what a rule needs ──
    "aianu-r3": [
      {
        kind: "duel",
        title: "The Administrator at One in the Morning",
        teaches: "Matching each rare, powerful administrative event to the check that exposes it: a short list, a change ticket, an owner, or a baseline for a setting. It practices the standing rules and the deletion trap of the third reading. On the job these are the events reviewed every single time, with no statistics.",
        hints: [
          "For each move, ask what the firm would need to see for it to be legitimate: a named person on a short list, a ticket, an owner, or an approved source.",
          "One move hides deletions without writing any deletion record. The card that stops it watches the setting itself, not the chats.",
        ],
        primer: {
          title: "Events that need no baseline",
          points: [
            "Some actions are so rare and so powerful that every occurrence is reviewed: data exports, new keys, sign-in and network limits, integrations, organization settings.",
            "The review is always the same shape: **is the actor on the short list for this action, and is there a change ticket?**",
            "Read **actor.type** first: a user_actor is a signed-in person, an api_actor is a key, named by actor.api_key_id.",
            "A shorter retention period lets the policy remove chats, and the feed writes no claude_chat_deleted for those removals.",
          ],
          example: {
            label: "Worked example (another system)",
            lines: [
              "A payroll admin changes a bank account at 01:00. The rule does not ask whether this is unusual for them.",
              "It asks: is the admin on the payroll change list, and is there a ticket? Neither: escalate.",
            ],
          },
        },
        prompt: "Someone holding an IT administrator's session at Calder & Rowe plays five moves after midnight. Answer each one with the check that exposes it. Played cards are gone, and a wrong card costs a life.",
        attacker: "An intruder in an IT administrator's session",
        moves: [
          { id: "m1", move: "Creates a new key", detail: "api_key_created · actor.type user_actor · 00:52 · no ticket", counter: "keyreg", hint: "A key works without a password or MFA prompt. Who owns it?", why: "Every key must have a named owner and a ticket. This one has neither: revoke it and find out what it has called since." },
          { id: "m2", move: "Starts a full data export", detail: "org_data_export_started · 01:04 · the same session", counter: "explist", hint: "Only a few people may do this, and never without paperwork.", why: "Two named people may export, each under a ticket. The administrator is not one of them and there is no ticket." },
          { id: "m3", move: "Removes the office network limit", detail: "org_ip_restriction_deleted · 01:09", counter: "netchange", hint: "This changes where the assistant can be reached from.", why: "Network limits change only under an approved change. Without one, restore the limit and treat every sign-in since as suspect." },
          { id: "m4", move: "Shortens how long chats are kept", detail: "claude_organization_settings_updated · retention period cut · 01:15", counter: "retwatch", hint: "After this, chats can disappear and leave no deletion record.", why: "The retention policy removes chats with no claude_chat_deleted record, so the change itself is the only trace. Alert on the setting." },
          { id: "m5", move: "Connects a new source", detail: "integration_user_connected · a storage drive outside the firm · 01:22", counter: "intlist", hint: "Is this a source the firm ever approved?", why: "Compare the source with the approved integrations. An unknown drive can feed documents in or pull answers out." },
        ],
        cards: [
          { id: "keyreg", name: "Key register check", effect: "Every new key needs a named owner and a ticket." },
          { id: "explist", name: "Exporter short list", effect: "Compare the actor with the people allowed to export, and the ticket." },
          { id: "netchange", name: "Network limit review", effect: "Match any change to sign-in or network rules with an approved change." },
          { id: "retwatch", name: "Retention setting watch", effect: "Alert whenever a retention period is changed, and by whom." },
          { id: "intlist", name: "Approved integrations list", effect: "Compare every new connected source with the list the firm signed off." },
          { id: "volume", name: "Raise the volume threshold", effect: "Moves the chat rule from 4 to 6 times the median." },
          { id: "viewcount", name: "Count viewed records", effect: "Counts claude_project_viewed per hour for the account." },
          { id: "mailask", name: "Email the administrator", effect: "Sends a question to the administrator's own mailbox." },
        ],
        lesson: "Rare, powerful events are judged against a list and a ticket, not against a baseline. And a missing deletion record never proves a chat still exists: watch the retention setting, because changing it is how chats vanish quietly.",
        fieldNote: "These types arrive in the same Compliance API Activity Feed as chats. Most SOCs give each one a standing rule that fires on every occurrence and checks the actor against a watchlist of approved administrators.",
      },
      {
        kind: "match",
        title: "Take a Rule Apart",
        teaches: "Naming the parts every behavioral rule needs, whether a UEBA product builds it or you write the query: entity, signal, baseline, peer group, joined context, exclusions and output. It practices the rule section of the third reading on a rule about uploads. On the job it is the checklist for a rule an analyst can actually triage.",
        hints: [
          "Read each left-hand item and ask what job it does in the rule: who is watched, what is counted, compared with what, or what is shown.",
          "Two items are easy to swap: the colleagues the account is compared with, and the account's own history. One is a group of people, the other a window of days.",
        ],
        primer: {
          title: "What a behavioral rule needs",
          points: [
            "An **entity** to profile and a **signal** to count.",
            "A **baseline** (a window and a median) and a **peer group** of accounts expected to behave alike.",
            "**Joined context** from other logs, and **exclusions** for known benign sources.",
            "An **output** that shows the usual value next to the observed one. An alert that only says \"unusual\" cannot be triaged.",
          ],
          example: {
            label: "Worked example (a VPN rule)",
            lines: [
              "Entity: the VPN user name. Signal: gigabytes downloaded per day. Baseline: 30-day median.",
              "Peer group: the user's team. Exclusion: the backup service account. Output: \"usual 2 GB, today 41 GB\".",
            ],
          },
        },
        prompt: "Gwendolen is drafting a new rule, Unusual uploads, for the Employment group. Match each piece of the draft to the part of the rule it fills.",
        pairs: [
          { id: "p1", left: "actor.user_id", right: "The entity the rule profiles", why: "The user ID stays the same when an email or a name changes, so the profile follows one person." },
          { id: "p2", left: "claude_file_uploaded per working day", right: "The signal it counts", why: "A person causes every upload, so the count measures the person and not an app." },
          { id: "p3", left: "Median of the last 20 working days", right: "The baseline", why: "A window and a median: the account's own usual day." },
          { id: "p4", left: "The nine Employment paralegals", right: "The peer group", why: "Accounts expected to behave alike. If they all rise together, look for a shared cause." },
          { id: "p5", left: "Sign-in country and DeviceDetail.isManaged", right: "Joined context from another log", why: "Context from the identity log turns a count into a story about where and on what." },
          { id: "p6", left: "Uploads by the knowledge team's approved bulk-load key", right: "An exclusion for a known benign source", why: "A known, approved source that would otherwise fire the rule every week." },
          { id: "p7", left: "\"Usual 9, today 36\" in the alert text", right: "Output that shows usual beside observed", why: "The analyst sees the size of the jump at once, without rebuilding the baseline." },
        ],
        fieldNote: "Whether the rule lives in a UEBA product or in a scheduled SIEM query, write these seven parts down in the rule's description. The next analyst who tunes it will need to know which part to change.",
      },
    ],
  },
};

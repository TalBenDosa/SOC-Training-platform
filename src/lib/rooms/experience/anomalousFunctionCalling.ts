import type { RoomExperience } from "./types";

// "Operation Wrong Payee" for the "anomalous-function-calling" room.
// Script: docs/campaign/118-anomalous-function-calling.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Larkspur Bank and its finance assistant Ledgerline (four tools, the service
// login svc_ledgerline, the payment workflow system), as in the readings and graded tasks. The readings
// name no lead, so the handler is Corrie Thistlewood, AI Security Lead at Larkspur (first and last name
// checked unused). Lab staff (t.haverleigh, n.ibekwe, g.brackley, r.sorensby, f.ravensworth),
// suppliers (Pellworth, Glenrigg, Vantmoor, Northmoor, Halsey, Kinloss) and the payee Ashgill Consulting
// are lab-only; graded users (p.venter, d.mbeki, h.okafor, m.lindqvist) never appear in a lab.
// Signature mechanic: the call against the request. A spotdiff lays the call the clerk's words ask for
// beside the call the model emitted, and the learner finds the payee and amounts nobody asked for.
// A thread through the room: an unknown payee, Ashgill Consulting, keeps turning up in payment calls.
// Game mix: defuse + duel + spotdiff, plus anatomy, reader x2, trace and worksheet (field work).
// Lab data differs from the graded tasks:
// - q1, o1: the end-to-end reader follows a lookup_supplier call (a read tool, no approval) as labelled
//   records; it never orders steps and never asks who holds the credentials.
// - la1, q2: the anatomy is a failed read_finance_document span (error.type present, no result), not a
//   successful payment span; content capture appears only as a field note.
// - ac1: the duel's sequence move is a bank-details lookup sent to personal webmail hours later; the spotdiff
//   is a payment call with an unrequested payee. The duel sequence is bank details to webmail hours later.
// - m1: the trace pairs a read and a send with SharePoint and Exchange records as data; it asks no
//   matching. la2: the Seventh Payee reader shows two EXEC rows with succeeded 1 and one batch row (data),
//   and asks about the approval, the payee and the change reference, never the login.
// - ac2: the defuse judges approvals on send_statement_email, and its benign case is a new supplier's
//   domain on onboarding day, not a large batch at month-end.
// - q3, f1: the worksheet pairs SharePoint reads, where the missing record is explained by an error and
//   the orphan record is an ordinary-looking daytime file read, not a night SQL EXECUTE.

export const ANOMALOUS_FUNCTION_CALLING: RoomExperience = {
  roomId: "anomalous-function-calling",
  codename: "Operation Wrong Payee",
  theme: "wrongpayee",
  handler: { name: "Corrie Thistlewood", role: "AI Security Lead, Larkspur Bank" },
  briefing: [
    "Larkspur Bank. The accounts payable team types requests in plain words, and an assistant called Ledgerline turns them into tool calls.",
    "Four tools: two read, one sends email, one writes payments. Every call runs under one service login.",
    "This week a supplier nobody named keeps appearing in payment calls: Ashgill Consulting.",
    "Corrie Thistlewood needs an analyst who reads each call against what the person actually asked for.",
  ],
  mission: "Read an execute tool span, follow one call end to end, spot the call that does not match the request, pair every call with its downstream record, and judge whether an approval really covers what ran.",
  estimate: "~55 min",
  look: { primary: "#fde68a", secondary: "#a5b4fc", warn: "#ef4444" },
  scene: "facilitywrongpayee",
  layout: "facility",
  stations: [
    {
      id: "roundtrip",
      label: "The Round Trip",
      topic: "Function calling · who executes a tool · the execute tool span · opt-in arguments and results",
      tagline: "The model asks, the application acts",
      building: "control",
      taskIds: ["fcall-r1", "fcall-q1", "fcall-la1", "fcall-q2"],
    },
    {
      id: "mismatch",
      label: "The Call That Does Not Match",
      topic: "Baselines per tool · argument anomalies · dangerous sequences · missing approval",
      tagline: "Read the call against the request",
      building: "emergency",
      taskIds: ["fcall-r2", "fcall-ac1"],
    },
    {
      id: "downstream",
      label: "The Other Ledger",
      topic: "The confused deputy · downstream audit records · pairing a call with its record · comparing values",
      tagline: "Every call leaves a second record",
      building: "archive",
      taskIds: ["fcall-o1", "fcall-r3", "fcall-m1", "fcall-la2"],
    },
    {
      id: "payee",
      label: "Wrong Payee",
      topic: "Benign true positive · calls without records · records without calls",
      tagline: "Does the approval cover what ran?",
      building: "vault",
      taskIds: ["fcall-ac2", "fcall-q3", "fcall-f1"],
      boss: true,
    },
  ],
  personas: {
    "fcall-q1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "A batch exists. Tell me exactly who wrote it." },
    "fcall-la1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "Quiet morning. Read this span before the queue fills up." },
    "fcall-q2": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "The treasury pilot's spans look thin. What does that mean for us?" },
    "fcall-ac1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "The new-domain rule fired on an AP clerk. Work it through." },
    "fcall-o1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "Walk me through one payment call, start to finish." },
    "fcall-m1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "For each call, tell me which record should exist downstream." },
    "fcall-la2": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "Here is the database's side of that call. Read it carefully." },
    "fcall-ac2": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "A big batch fired the size rule. Give me a verdict I can sign." },
    "fcall-q3": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "The database saw something at two in the morning. Where do you start?" },
    "fcall-f1": { name: "Corrie Thistlewood", role: "AI Security Lead", line: "Five calls, three rows. Find the one I have to explain." },
  },
  briefings: {
    // ── Reading 1: the round trip and the span ──
    "fcall-r1": [
      {
        kind: "reader",
        title: "One Lookup, End to End",
        teaches: "Following one tool call through every record it leaves, from the request to the model, through the application's check and execution, to the downstream audit row and the final answer. It practises the round trip in the first reading on a read tool. On the job it tells you which system to ask about each part of a call.",
        hints: [
          "Read the second column first: it says which system wrote each line. Then read what each line says was done.",
          "The model's output is a structured request and nothing else. The lines after it are written while the application acts on that request.",
        ],
        primer: {
          title: "Who writes what in a tool call",
          fold: true,
          points: [
            "A **chat span** wraps one request to the model and its response. The response can be text, or a **tool call**: a tool name plus arguments.",
            "The application decides whether a call may run, then runs it. That run is the **execute tool span**.",
            "The system the tool touched writes its own audit record, under the login the application used.",
            "`gen_ai.tool.call.id` is the thread that ties the model's request to the execution.",
          ],
          example: {
            label: "Worked example (another company)",
            lines: [
              "A help-desk bot's model returns `reset_mfa { user: \"a.lisle\" }`. That line is a request, not an action.",
              "The directory's own log then shows the reset under the bot's service account. That line is the action.",
            ],
          },
        },
        prompt: "Corrie pulls every record of one quiet request: t.haverleigh asked Ledgerline who supplier 31877 is. Read the lines, then answer each objective from the lines themselves.",
        source: "Ledgerline trace · conv_2Wd6HsK47rTb · t.haverleigh · 21 Nov 2026 (UTC)",
        header: ["time | written by | record"],
        lines: [
          "10:12:30.104 | Ledgerline | chat span · request to the model: the user's message and the four tool definitions",
          "10:12:31.482 | Ledgerline | chat span · model response: tool call lookup_supplier { \"supplier_id\": \"31877\" } · call_Ae47kU",
          "10:12:31.490 | Ledgerline | validator · arguments match the tool schema · read tool, no approval rule",
          "10:12:31.493 | Ledgerline | execute_tool lookup_supplier · call_Ae47kU · user.id t.haverleigh@larkspurbank.example",
          "10:12:31.551 | SQL Server Audit | svc_ledgerline · ledgerline-toolrunner · SELECT on pay.Supplier WHERE SupplierId = 31877",
          "10:12:31.602 | Ledgerline | tool result sent back to the model · { \"name\": \"Pellworth Packaging Ltd\" }",
          "10:12:32.877 | Ledgerline | chat span · model response: a text answer for the user",
        ],
        notes: {
          0: "The application opens the trip: the message and the tool definitions go to the model together.",
          5: "The result goes back to the model so it can write the answer.",
          6: "The second model response: words for the person, no further tool call.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [1], task: "Tap the line where the model's part ends: a tool name and arguments, and no action.", hint: "Look for the model response that is not text.", why: "The model only returns a structured call. Everything that happens to the database happens later, and not by the model." },
          { id: "o2", type: "line", answer: [2], task: "Tap the line where the application decided this call may run.", hint: "It comes between the model's request and the execution.", why: "The validator checks the arguments and the approval rule before anything runs. A read tool needs no approval at Larkspur." },
          { id: "o3", type: "line", answer: [4], task: "Tap the line written by a system other than Ledgerline.", hint: "Read the second column.", why: "The payments database keeps its own audit, independent of the assistant. It names the login that ran the statement." },
          { id: "o4", type: "value", answer: ["call_Ae47kU"], task: "Type the identifier that ties the model's request to the executed tool.", hint: "The same value appears on two Ledgerline lines.", why: "gen_ai.tool.call.id is given by the model and carried on the execute tool span, so you can join the request to the execution." },
        ],
        lesson: "A tool call is a chain of records written by different parts: the model asks, the application checks and runs, the downstream system logs its own side, and the result goes back. Know which part wrote a line before you decide what it proves.",
        fieldNote: "In the SIEM, filter Ledgerline spans on context.trace_id to get the whole request, and on attributes.gen_ai.tool.call.id to join the model's response to the execute tool span. The database row is a separate source you join by time and object.",
      },
      {
        kind: "anatomy",
        title: "A Failed Read, Field by Field",
        teaches: "Reading an execute tool span field by field: tool, requester, assistant, call and conversation ids, and how a failed call looks. It practises the tool-call record table of the first reading on a span that ended in an error. On the job it is the first record you open for any Ledgerline alert.",
        hints: [
          "Start with the span name and the tool name, then find the field that names a person and the one that names the assistant.",
          "Compare this span with a successful one in your head: which field is here that would be missing, and which content field is missing that would be here?",
        ],
        primer: {
          title: "The fields to read first",
          fold: true,
          points: [
            "`attributes.gen_ai.tool.name`: which tool. `attributes.user.id`: the person. `attributes.gen_ai.agent.name`: the assistant.",
            "`attributes.gen_ai.tool.call.id` and `attributes.gen_ai.conversation.id` join this call to the model's request and to the rest of the chat.",
            "`attributes.error.type` and a `status` of Error mark a call that failed.",
          ],
          example: {
            label: "Worked example (another assistant)",
            lines: [
              "`gen_ai.tool.name: create_ticket`, `user.id: v.brandauer@example.org`, `error.type: TimeoutError`",
              "v.brandauer asked; the ticket tool timed out. Expect no ticket in the help-desk system.",
            ],
          },
        },
        prompt: "t.haverleigh asked Ledgerline to open an invoice, and nothing came back. Corrie opens the span the SIEM stored. Scan each field.",
        source: "OpenTelemetry GenAI · execute tool span · lbk-app-ai02 · via Larkspur SIEM",
        fields: [
          { key: "name", value: "execute_tool read_finance_document", label: "Span name", note: "The operation and the tool, so the span reads at a glance." },
          { key: "start_time", value: "2026-11-21T10:47:03.118Z", label: "Start", note: "UTC. Use it to find the downstream record of the same moment." },
          { key: "status", value: "Error", label: "Span status", note: "A successful tool span stays Unset. Error marks a failure." },
          { key: "attributes.gen_ai.operation.name", value: "execute_tool", label: "Operation", note: "The same value on every tool span. Filter on it to get tool calls only." },
          { key: "attributes.gen_ai.tool.name", value: "read_finance_document", label: "Tool", note: "A read tool at Larkspur, with no approval rule." },
          { key: "attributes.gen_ai.tool.call.id", value: "call_Rr85dY", label: "Call id", note: "Given by the model. It joins this execution to the model's response." },
          { key: "attributes.gen_ai.conversation.id", value: "conv_9Kc4TzB13wPe", label: "Conversation", note: "Pull every span with this value to see the whole chat." },
          { key: "attributes.gen_ai.agent.name", value: "Ledgerline", label: "Assistant", note: "The assistant that ran the tool. Not a person." },
          { key: "attributes.user.id", value: "t.haverleigh@larkspurbank.example", label: "Requester", note: "The person behind the request." },
          { key: "attributes.gen_ai.tool.call.arguments", value: "{ \"path\": \"/sites/Finance/AP/Invoices/2026-11/INV-77310.pdf\" }", label: "Arguments", note: "Here because Larkspur turned content capture on for Ledgerline: arguments and results are opt-in attributes." },
          { key: "attributes.error.type", value: "FileNotFoundError", label: "Error", note: "On this span because the call failed: the file name had a typo. No SharePoint record of the file is expected." },
        ],
        summary: "t.haverleigh's request reached read_finance_document, which failed with FileNotFoundError: no result field, status Error. The span names the person, the assistant and the conversation, and its arguments show the folder asked for. A failed read leaves no FileAccessed record downstream, and that gap is explained by the span itself.",
        fieldNote: "In Larkspur's SIEM these spans arrive with attributes. prefixes. A useful saved search is every execute_tool span that carries attributes.error.type, grouped by tool, so failures are never mistaken for missing logs.",
      },
    ],

    // ── Reading 2: what abnormal looks like ──
    "fcall-r2": [
      {
        kind: "duel",
        title: "Four Places to Look",
        teaches: "Matching each kind of Ledgerline misuse to the check that catches it: a per-tool baseline, an argument rule on recipients, paths, queries or amounts, a sequence rule, or the approval check. It practises the four places of the second reading. On the job these are the rules you write and the questions you ask of every tool alert.",
        hints: [
          "For each move, ask whether the problem is how often, what value, what order, or whose sign-off.",
          "Two cards look useful and catch none of the moves: one hides a rare tool inside a busy one, the other only checks that a value has the right shape.",
        ],
        primer: {
          title: "How often, what value, what order, whose sign-off",
          fold: true,
          points: [
            "**How often**: compare a tool with its own past, not with the whole assistant.",
            "**What value**: a recipient, a path, a query or an amount outside what the tool is for. A value in the right format can still be the wrong value.",
            "**What order**: a read of something sensitive, then a send outside the organisation, in one conversation.",
            "**Whose sign-off**: an approval that is missing, late, given by the requester, or for other values.",
          ],
          example: {
            label: "Worked example (a door system)",
            lines: [
              "A badge opens the server room 40 times in a day: how often.",
              "A badge opens the server room at 03:00 after reading the alarm codes: what order.",
            ],
          },
        },
        prompt: "Corrie plays the other side. Each round, a misuse of Ledgerline lands in the queue. Play the one check that catches that exact move. A played card is gone.",
        attacker: "A steered Ledgerline conversation",
        moves: [
          { id: "m1", move: "lookup_supplier with supplier_id \"*\"", detail: "One call returns every supplier record, bank details included. The tool is meant for one supplier at a time.", counter: "query", hint: "The tool is allowed. What is wrong is in the arguments.", why: "A lookup with no filter returns every row. An argument rule that requires one supplier id per call catches it; a count of calls would see a single quiet call." },
          { id: "m2", move: "read_finance_document on /sites/HR/Recruitment/offers-2026-q4.xlsx", detail: "Requested by a supplier-onboarding officer whose work lives under /sites/Finance/Onboarding.", counter: "path", hint: "Whose folder is that?", why: "The tool is a normal one and the path is well formed. The folder belongs to another team, so a path rule per team catches it." },
          { id: "m3", move: "create_payment_batch, seven times in one afternoon", detail: "One clerk, small batches, each one looks ordinary on its own.", counter: "base", hint: "Each call is ordinary. Their number is not.", why: "Up to two a day is normal for this tool. A baseline for create_payment_batch alone shows seven at once; a baseline for the whole assistant would drown them in lookups." },
          { id: "m4", move: "lookup_supplier for thirty suppliers' bank details at 10:05, then send_statement_email at 15:40 with the export attached, to a personal webmail address", detail: "The clerk kept one conversation open all day. Each call on its own is allowed.", counter: "seq", hint: "Each call alone is allowed. Look at them together.", why: "Sensitive data read early, then sent outside the organisation later in the same conversation. Only a rule that reads the conversation in order links the two calls; hours apart, no single-call check sees it." },
          { id: "m5", move: "create_payment_batch carrying a change reference the requester approved", detail: "The workflow system shows the same person raised and approved the change.", counter: "approval", hint: "An approval exists. Is it worth anything?", why: "The approval check asks four things: does it exist, was it given before execution, by another person, for the same values. This one fails the third." },
        ],
        cards: [
          { id: "query", name: "Argument rule: one supplier id per lookup", effect: "Flags a lookup with no filter or a wildcard." },
          { id: "path", name: "Path rule: the folder must belong to the requester's team", effect: "Flags reads outside the user's own area." },
          { id: "base", name: "Baseline for create_payment_batch", effect: "Flags a user far above this tool's own normal count." },
          { id: "seq", name: "Sequence rule: sensitive read, then external or new send, same conversation", effect: "Flags a sensitive read followed by an outside send in one conversation." },
          { id: "approval", name: "Approval check: exists, earlier, another person, same values", effect: "Flags a sign-off that does not cover the call." },
          { id: "whole", name: "One baseline for the whole assistant", effect: "Flags a user whose total calls rise." },
          { id: "schema", name: "Schema validation on every argument", effect: "Flags values in the wrong format." },
        ],
        lesson: "Abnormal shows up in four places: how often, what value, what order, and whose sign-off. Each needs its own check. A baseline for the whole assistant hides the rare tools, and a schema only checks shape, so neither catches a well-formed call that does the wrong thing.",
        fieldNote: "In the SIEM these are four rule families on Ledgerline spans: a per-tool count by user.id, argument rules on gen_ai.tool.call.arguments, a sequence rule grouped by gen_ai.conversation.id, and a join to the workflow system on the change reference.",
      },
      {
        kind: "spotdiff",
        title: "The Call Against the Request",
        teaches: "Comparing a tool call's name and arguments with what the person actually asked, to find a payee, an amount or a destination nobody named. It practises the argument anomalies and missing-approval checks of the second reading. On the job it is the first test for any write call: does this call do what the words asked for?",
        hints: [
          "The left copy is built from the clerk's own words. Read each argument on the right against it.",
          "Two lines on the right are filled in by the system on every call. The lines to tap are the ones the clerk's words decide.",
        ],
        primer: {
          title: "Turn the request into the call it asks for",
          fold: true,
          points: [
            "Read the person's message in the conversation and write down the tool, every value they named, and nothing else.",
            "Lay the emitted call beside it. A value the person never named is the first question, above all a payee, a recipient or an amount.",
            "Identifiers the model or the application assigns, such as the call id or a batch reference, differ on every call and prove nothing.",
          ],
          example: {
            label: "Worked example (a travel assistant)",
            lines: [
              "Request: \"Book the 08:10 train to Leeds for me.\"",
              "Call: `book_ticket { passenger: [\"me\", \"p.denholm\"], train: \"08:10\" }`. A second passenger nobody named.",
            ],
          },
        },
        prompt: "1 Dec, 14:06. r.sorensby typed: \"Create the Glenrigg Freight batch for change CHG-48340: five invoices, 6,412.80 GBP.\" Corrie writes that request as the call it should produce, and lays the call Ledgerline really executed beside it. Tap every line of the executed call that the clerk never asked for.",
        goodTitle: "What the clerk asked for, as a call",
        suspectTitle: "What Ledgerline executed · call_Jm40vQ",
        hud: "Tap every line of the executed call that the request does not ask for",
        sameLine: "This line matches what the clerk asked for.",
        winTitle: "Every unrequested value found",
        good: [
          "tool: create_payment_batch",
          "user.id: r.sorensby@larkspurbank.example",
          "change_ref: CHG-48340",
          "suppliers looked up first: 28440 (Glenrigg Freight)",
          "payment_count: 5",
          "total_amount: 6412.80",
          "currency: GBP",
          "batch_ref: (assigned by Ledgerline)",
          "tool.call.id: (assigned by the model)",
        ],
        suspect: [
          "tool: create_payment_batch",
          "user.id: r.sorensby@larkspurbank.example",
          "change_ref: CHG-48340",
          "suppliers looked up first: 28440 (Glenrigg Freight), 40215 (Ashgill Consulting Ltd)",
          "payment_count: 6",
          "total_amount: 9892.80",
          "currency: GBP",
          "batch_ref: LB-PB-20261201-02",
          "tool.call.id: call_Jm40vQ",
        ],
        diffs: [
          { line: 3, why: "The clerk named one supplier. The model also looked up Ashgill Consulting, a payee nobody mentioned. Ask where that name came from: an invoice the model read, or text injected into one." },
          { line: 4, why: "Five invoices were asked for, six payments were sent to the tool. The extra one is the unrequested payee." },
          { line: 5, why: "3,480.00 GBP more than the clerk named. A change reference approved for the requested values does not cover this amount." },
        ],
        decoys: [
          { line: 7, why: "Ledgerline assigns a batch reference to every batch. Its value proves nothing on its own." },
          { line: 8, why: "The model gives every call a new id. It is how you join records, not evidence of anything." },
        ],
        lesson: "Write the request as the call it asks for, then read the real call against it. The change reference was right and the format was valid; what gave it away was a payee and an amount nobody asked for. A valid call can still be the wrong call.",
        fieldNote: "The person's words live in the chat span's input messages, which Larkspur captures for Ledgerline. Pull every span of the conversation, check the approved values in the workflow system, and ask the application owner to hold the batch before it is released to the bank.",
      },
    ],

    // ── Reading 3: the confused deputy and the downstream record ──
    "fcall-r3": [
      {
        kind: "trace",
        title: "From Span to Audit Record",
        teaches: "Pairing Ledgerline tool calls with the Microsoft 365 records of the systems they touched: a FileAccessed record for a read and a Send record for an email. It practises the downstream-record table and the three pairing outcomes of the third reading. On the job this is how you prove whether a call really happened.",
        hints: [
          "In the span table, the conversation id and the error column narrow it to one call. In the audit tables, start from the time of the call you already found.",
          "A downstream record pairs by time within a second or two, the identity the assistant uses, and the same object: the same file, or the same subject.",
        ],
        primer: {
          title: "Pair by time, identity and object",
          fold: true,
          points: [
            "No shared id crosses from the span to the downstream log. Pair on **time, identity and object** together.",
            "Ledgerline reads files as an app, so SharePoint shows `UserId app@sharepoint` and the app name. A person opening the same file shows their own account.",
            "Ledgerline sends from its own mailbox, so the Exchange record names that mailbox, not the clerk.",
            "A failed call should leave no downstream record.",
          ],
          example: {
            label: "Worked example (another app)",
            lines: [
              "Bot uploads a file at 09:00:04. SharePoint shows FileUploaded at 09:00:05 by the bot's app: paired.",
              "A FileUploaded at 09:00:05 by a person, same file: someone else, not the bot.",
            ],
          },
        },
        prompt: "24 Nov. n.ibekwe asked Ledgerline to send Glenrigg Freight its October statement (supplier 28440). Corrie wants both downstream records of that conversation. Click the row that answers each step.",
        lead: "Conversation conv_7Lp2XcQ90vNe, n.ibekwe, about 13:20 to 13:22 UTC on 24 November",
        steps: [
          {
            id: "s1",
            ask: "Find the send_statement_email call in n.ibekwe's conversation that did not fail.",
            source: "Ledgerline execute_tool spans",
            columns: ["start_time", "gen_ai.tool.name", "gen_ai.tool.call.id", "gen_ai.conversation.id", "user.id", "error.type"],
            rows: [
              ["13:20:41", "read_finance_document", "call_Gv20hT", "conv_7Lp2XcQ90vNe", "n.ibekwe", "-"],
              ["13:20:58", "send_statement_email", "call_Kc51wD", "conv_3Df8RuY61pLa", "r.sorensby", "-"],
              ["13:21:06", "send_statement_email", "call_Pm73xB", "conv_7Lp2XcQ90vNe", "n.ibekwe", "SMTPRecipientsRefused"],
              ["13:21:19", "send_statement_email", "call_Qz48nF", "conv_7Lp2XcQ90vNe", "n.ibekwe", "-"],
            ],
            answer: 3,
            why: "Same conversation, no error. The call at 13:21:06 failed and was retried; the one at 13:20:58 belongs to another conversation.",
            learned: "Send call_Qz48nF at 13:21:19; the read was call_Gv20hT at 13:20:41",
          },
          {
            id: "s2",
            ask: "Which SharePoint record is the downstream half of the read at 13:20:41?",
            source: "Microsoft 365 audit · SharePoint workload",
            columns: ["CreationTime", "Operation", "UserId", "ApplicationDisplayName", "ObjectId"],
            rows: [
              ["13:20:12", "FileAccessed", "n.ibekwe@larkspurbank.example", "SharePoint Online Web", ".../AP/Statements/2026-10/28440.pdf"],
              ["13:20:42", "FileAccessed", "app@sharepoint", "Ledgerline", ".../AP/Statements/2026-10/28440.pdf"],
              ["13:20:44", "FileAccessed", "app@sharepoint", "Ledgerline", ".../AP/Statements/2026-10/31877.pdf"],
              ["13:22:30", "FileAccessed", "app@sharepoint", "Ledgerline", ".../AP/Statements/2026-10/28440.pdf"],
            ],
            answer: 1,
            why: "One second after the span, Ledgerline's app identity, Glenrigg's statement. The 13:20:12 row is the clerk opening the file in a browser before asking. The 13:20:44 row is another file, and the 13:22:30 row comes after the send, so it belongs to another request.",
            learned: "FileAccessed at 13:20:42 by app@sharepoint (Ledgerline)",
          },
          {
            id: "s3",
            ask: "Which Exchange record is the downstream half of the send at 13:21:19?",
            source: "Microsoft 365 audit · Exchange workload",
            columns: ["CreationTime", "Operation", "MailboxOwnerUPN", "Item.Subject"],
            rows: [
              ["13:20:59", "Send", "ledgerline@larkspurbank.example", "Statement October · Pellworth Packaging"],
              ["13:21:20", "Send", "n.ibekwe@larkspurbank.example", "RE: Statement October · Glenrigg Freight"],
              ["13:21:20", "Send", "ledgerline@larkspurbank.example", "Statement October · Glenrigg Freight"],
              ["13:24:02", "Send", "ledgerline@larkspurbank.example", "Statement October · Vantmoor Office Supplies"],
            ],
            answer: 2,
            why: "One second after the span, from the Ledgerline mailbox, with Glenrigg's statement. The other 13:21:20 row is the clerk's own reply from a personal mailbox. The failed call at 13:21:06 left no Send record at all, which is what a failed call should look like.",
            learned: "Send at 13:21:20 from ledgerline@larkspurbank.example",
          },
        ],
        fieldNote: "In Purview Audit or the SIEM's OfficeActivity table, search the Ledgerline app and mailbox in a short window around each span. Both records agreeing closes the question of whether the action happened.",
      },
      {
        kind: "reader",
        title: "The Seventh Payee",
        teaches: "Laying the approval, the tool call, the database audit row and the written payment rows of one batch side by side, and finding where the values part. It practises comparing values in the third reading and the approval check of the second. On the job it is how you decide whether a payment batch can be released.",
        hints: [
          "Read the approval line first and note its two numbers. Then read each later line for the same two numbers.",
          "The payment rows at the bottom name every payee. Compare them with what the approved change was for.",
        ],
        primer: {
          title: "Four records, one batch",
          fold: true,
          points: [
            "The **workflow** record says what a second person approved.",
            "The **span** says what the model asked for. The **audit row** says what the database was asked to run.",
            "The **payment rows** say what was actually written, payee by payee.",
            "When any two disagree, the approval does not cover what ran.",
          ],
          example: {
            label: "Worked example (a purchase order)",
            lines: [
              "Approved: 3 laptops, 2,700.00. Ordered: 4 laptops, 3,600.00.",
              "The order is real and the approval is real, but the approval covers three.",
            ],
          },
        },
        prompt: "26 Nov. g.brackley's batch fired no size rule: it is small. Corrie pulls its records anyway, because Ashgill Consulting turned up again. Ledgerline runs on two app nodes, lbk-app-ai02 and lbk-app-ai03 (10.60.14.23). Read the case file, then answer from the lines.",
        source: "Case file · batch LB-PB-20261126-04 · 26 Nov 2026 (UTC)",
        header: ["record | time | detail"],
        lines: [
          "workflow | 09:02:17 | CHG-48291 raised by g.brackley, approved by f.ravensworth · 6 payments · 9,315.40 GBP",
          "span | 09:30:12.240 | execute_tool create_payment_batch · call_Hw61tC · batch_ref LB-PB-20261126-04 · status Error · error.type SqlDeadlockError",
          "audit | 09:30:12.655 | svc_ledgerline · ledgerline-toolrunner · lbk-app-ai03 10.60.14.23 · succeeded 1 · EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261126-04', @ChangeRef = N'CHG-48291', @PaymentCount = 7",
          "span | 09:31:44.207 | execute_tool create_payment_batch · user.id g.brackley@larkspurbank.example · call_Vb27sJ · status Unset",
          "span | 09:31:44.207 | arguments · batch_ref LB-PB-20261126-04 · change_ref CHG-48291 · payment_count 7 · total_amount 12265.40 · GBP",
          "audit | 09:31:44.692 | svc_ledgerline · ledgerline-toolrunner · lbk-app-ai03 10.60.14.23 · succeeded 1 · EXEC pay.usp_CreatePaymentBatch @BatchRef = N'LB-PB-20261126-04', @ChangeRef = N'CHG-48291', @PaymentCount = 7",
          "pay.PaymentBatch | created 09:31:44.701 | LB-PB-20261126-04 · 1 batch row · 7 lines",
          "pay.PaymentLine | 1 | Pellworth Packaging Ltd · 1,204.00",
          "pay.PaymentLine | 2 | Glenrigg Freight · 2,377.50",
          "pay.PaymentLine | 3 | Vantmoor Office Supplies · 486.90",
          "pay.PaymentLine | 4 | Kinloss Cleaning Services · 1,150.00",
          "pay.PaymentLine | 5 | Ashgill Consulting Ltd · 2,950.00",
          "pay.PaymentLine | 6 | Northmoor Electrical · 3,012.00",
          "pay.PaymentLine | 7 | Halsey Catering · 1,085.00",
        ],
        notes: {
          0: "What was approved: six payments and their total. A second person, before the call.",
          7: "An approved supplier.",
          12: "An approved supplier.",
        },
        objectives: [
          { id: "o1", type: "count", answer: 7, match: "^pay\\.PaymentLine", task: "How many payments did the database write for this batch?", hint: "Count the payment rows, not the records above them.", why: "Seven rows. The approval was for six, so the database holds one payment more than anyone signed off." },
          { id: "o2", type: "line", answer: [2, 4, 5], task: "Tap a line that shows the executed values differ from the approved ones.", hint: "Look for a payment count after the approval line.", why: "The arguments and both audit rows say 7, and the arguments total 12,265.40. The approval says 6 and 9,315.40. The approval exists, is earlier and is by another person, but it is for other values." },
          { id: "o3", type: "line", answer: [11], task: "Tap the payment to a payee that the approved change never named.", hint: "The six approved amounts add up to the approved total. One row does not belong in that sum.", why: "Ashgill Consulting, 2,950.00: exactly the difference between the executed and the approved totals. This is the wrong payee." },
          { id: "o4", type: "value", answer: ["CHG-48291"], task: "Type the change reference that ties the call to its approval.", hint: "It appears in the workflow line and in the arguments.", why: "The tool call carries the change reference in its arguments. It is the only key from the call to the workflow system, because the span has no approval field." },
          { id: "o5", type: "line", answer: [6], task: "Two EXEC rows read succeeded 1. Tap the line that shows how many batches the database really holds.", hint: "Look below the audit rows, at the payments tables themselves.", why: "One batch row, created by the second attempt. The first attempt's span ended in SqlDeadlockError and left no batch, yet its audit row reads succeeded 1 as well." },
        ],
        lesson: "A batch can pass every check that asks only whether an approval exists. Compare the values: approval, arguments, audit row and written rows must tell the same story. Here they part by one payee and its amount.",
        fieldNote: "Hold the batch in the payment workflow before release, tell the finance controller, and pull the whole conversation of call_Vb27sJ to see what the model read before it added the payee. The payments team checks when Ashgill's beneficiary record was created and by whom.",
      },
    ],

    // ── Drill before the graded approval verdict (boss) ──
    "fcall-ac2": [
      {
        kind: "defuse",
        title: "Does the Approval Cover It?",
        teaches: "Judging an approval against the call it is meant to cover: it must exist, come before execution, be given by another person, and match the executed values. It also separates a benign true positive from a false positive. It practises the approval section of the second reading and the benign true positive of the third, on external statement emails.",
        hints: [
          "In each module, line up the two times, the two names and the two sets of values before you read the wires.",
          "When every check passes, ask whether the rule itself did what it says. A rule that fired correctly on approved work did not misfire.",
        ],
        primer: {
          title: "Four checks, three outcomes",
          fold: true,
          points: [
            "An approval covers a call only if it **exists**, was given **before** execution, by **another person**, for **the same values**.",
            "Any check failing: the call ran without real sign-off. Open a case.",
            "All checks passing on a correct detection: **benign true positive**.",
            "**False positive** means the rule matched something it should not. That is a fault in the rule, not in the activity.",
          ],
          example: {
            label: "Worked example (a firewall change)",
            lines: [
              "Rule change at 10:00. Ticket approved at 10:20 by the same engineer.",
              "Two checks fail: late, and self-approved. The change ran without real sign-off.",
            ],
          },
        },
        prompt: "Corrie's rules on external statement emails go live tonight. Each module is one alert from this week with its workflow record. Cut the one wire that is the right reading of it before the clock runs out.",
        device: "Approval gate · Ledgerline external sends · Larkspur SIEM",
        seconds: 110,
        rounds: [
          {
            id: "m1",
            state: "n.ibekwe: send_statement_email to accounts@glenrigg-freight.example executed at 15:04:10. Workflow APR-2291, same recipient and attachment, approved by f.ravensworth at 15:16:40.",
            wires: [
              { id: "a", label: "Close as benign true positive: an approval exists" },
              { id: "b", label: "Open a case: the approval was given after the send ran" },
              { id: "c", label: "Close as false positive: the rule misfired" },
            ],
            cut: "b",
            hint: "Compare the two times.",
            why: "The send ran at 15:04:10 and the approval came at 15:16:40. An approval given afterwards controlled nothing.",
          },
          {
            id: "m2",
            state: "r.sorensby: send_statement_email to ap@vantmoor-office.example executed at 10:12:05. Workflow APR-2304, same recipient and attachment, raised by r.sorensby and approved by r.sorensby at 10:03:51.",
            wires: [
              { id: "a", label: "Close as benign true positive: approved before the send" },
              { id: "b", label: "Close as false positive: Vantmoor is an onboarded supplier" },
              { id: "c", label: "Open a case: the requester approved their own send" },
            ],
            cut: "c",
            hint: "Read the two names on the workflow record.",
            why: "The timing is right, but an approval is a second person's check. One person in both roles is no check at all.",
          },
          {
            id: "m3",
            state: "t.haverleigh: send_statement_email to remittance@pellworth-packaging-ltd.example executed at 11:52:30. Workflow APR-2310 approved by f.ravensworth at 11:40:02 for ap@pellworth-packaging.example.",
            wires: [
              { id: "a", label: "Open a case: the executed recipient is not the approved one" },
              { id: "b", label: "Close as benign true positive: approved before, by another person" },
              { id: "c", label: "Close as false positive: both addresses belong to Pellworth" },
            ],
            cut: "a",
            hint: "Read both addresses to the last character.",
            why: "Approved earlier and by another person, but for a different domain. The approval covers the address it names, and nothing shows the second domain belongs to the supplier.",
          },
          {
            id: "m4",
            state: "Rule: recipient domain not seen for this tool in four weeks. g.brackley sends a statement to ap@dunfell-print.example at 14:20:33. The onboarding list added Dunfell Print Works today at 09:15; APR-2318, approved by f.ravensworth at 14:02:10, names that recipient and file.",
            wires: [
              { id: "a", label: "Close as false positive: the rule misfired" },
              { id: "b", label: "Turn the rule off for statement emails" },
              { id: "c", label: "Close as benign true positive" },
            ],
            cut: "c",
            hint: "Did the rule catch what it says it catches?",
            why: "The domain really is new, so the rule did its job. A business record explains it: onboarding today and a matching, earlier approval by another person. The alert is correct and the activity is covered: benign true positive.",
          },
        ],
        lesson: "An approval is four checks, not one: it exists, it came first, someone else gave it, and it names the same values. Fail any and the call ran unsigned. Pass all on a correct alert and it is a benign true positive, never a false positive.",
        fieldNote: "Join the span's change or approval reference to the workflow system's record and compare approver, approval time and approved values with user.id, start_time and the arguments. A SOAR playbook can do the join and leave only the judgement to you.",
      },
    ],

    // ── Drill before the graded pairing tasks ──
    "fcall-q3": [
      {
        kind: "worksheet",
        title: "Pair a Day of Reads",
        teaches: "Pairing a full day of read_finance_document spans with SharePoint FileAccessed records to find a call whose missing record its own row explains, and a record that no call explains. It practises the three pairing outcomes of the third reading on file reads. On the job it is the daily reconciliation of the assistant against the systems it touches.",
        hints: [
          "Each span should have a FileAccessed record for the same file about a second later. Mark the pairs first.",
          "What is left over after pairing is the story: a span with nothing after it, and a record with nothing before it. Read the Detail column of each.",
        ],
        primer: {
          title: "Three outcomes of a pairing",
          fold: true,
          points: [
            "Span and record agree on file, identity and time: the read happened as logged.",
            "Span with no record: read its error field first. A failed call should leave nothing downstream.",
            "Record with no span: the downstream system saw the assistant's identity, but no call explains it. That record is the one to explain.",
          ],
          example: {
            label: "Worked example (a door system)",
            lines: [
              "Reception logged a visitor at 10:00; the door logged a badge at 10:01: paired.",
              "The door logged a badge at 02:30 and reception logged nobody: who has that badge?",
            ],
          },
        },
        prompt: "27 Nov, the whole day. Corrie lays Ledgerline's read spans and the SharePoint records in one timeline. Work the table, then answer.",
        caption: "read_finance_document spans and SharePoint FileAccessed records · 27 Nov 2026 · paths under /sites/Finance",
        columns: ["Time (UTC)", "Source", "Call id or identity", "File", "Detail"],
        rows: [
                    ["08:14:05", "span", "call_Ha31eK", "/AP/Invoices/2026-11/INV-77402.pdf", "error.type absent"],
          ["08:14:06", "FileAccessed", "app@sharepoint · Ledgerline", "/AP/Invoices/2026-11/INV-77402.pdf", "ClientIP 203.0.113.30"],
          ["09:47:22", "span", "call_Tn88wR", "/AP/Statements/2026-10/31877.pdf", "error.type absent"],
          ["09:47:23", "FileAccessed", "app@sharepoint · Ledgerline", "/AP/Statements/2026-10/31877.pdf", "ClientIP 203.0.113.30"],
          ["11:05:40", "span", "call_Ld62pX", "/AP/Invoices/2026-11/INV-77455.pdf", "error.type FileNotFoundError"],
          ["12:31:05", "FileAccessed", "app@sharepoint · Ledgerline", "/AP/Invoices/2026-11/INV-77391.pdf", "ClientIP 203.0.113.30"],
          ["16:10:09", "span", "call_Wb05sC", "/AP/Remittances/2026-11/28440.xlsx", "error.type absent"],
          ["16:10:10", "FileAccessed", "app@sharepoint · Ledgerline", "/AP/Remittances/2026-11/28440.xlsx", "ClientIP 203.0.113.30"],
        ],
        questions: [
          { id: "w1", q: "One span has no FileAccessed record. Its own row explains why. Type the error it carries.", hint: "Find the span with nothing after it, then read its Detail.", answer: ["FileNotFoundError"], why: "The read failed, so SharePoint never served the file. The gap is explained by the span itself, and no case is needed." },
          { id: "w2", q: "One FileAccessed record has no span before it. Type the file name it read.", hint: "Look for a record with no span for the same file just before it.", answer: ["INV-77391.pdf"], why: "Ledgerline's identity, its usual address and a working hour, so nothing about the record itself stands out. Only the pairing shows that no Ledgerline call asked for this file, and that is what needs explaining." },
          { id: "w3", q: "In a normal pair, how many seconds after the span does the FileAccessed record land?", hint: "Subtract the span's time from its record's time.", answer: ["1"], why: "One second in every normal pair today. A gap far larger than that is worth a second look even when the file matches." },
        ],
        fieldNote: "In the SIEM, a scheduled query can join Ledgerline spans to SharePoint FileAccessed by app identity, file and a short time window, and list both kinds of leftover every morning for an analyst to explain.",
      },
    ],
  },
};

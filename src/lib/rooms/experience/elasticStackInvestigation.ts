import type { RoomExperience } from "./types";

// "Operation Clear Glass" for the "elastic-stack-investigation" room.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Brightwater Clinics (fictional). Signature mechanic: Discover emulated as a field console. The hunt
// lab builds a Kibana KQL filter line by line over an ECS table (results computed from the rows), the
// trace walks filter pivots across data views, and the worksheet is the visualisation built by hand.
// Arcade mix: deduce + hunt + spotdiff + tune.
//
// Lab data differs from the graded tasks: the labs work the bw-lab-* teaching wing, the 16 November
// svc_report case from 10.30.61.18 and the 15 November spray from 10.30.62.40, never the 18 November
// chain (bw-ws-0412, 10.30.40.77, a.feld, svc_backup, bw-ehr-app02, helpdesk_tmp) used by la1, ac2,
// la2, f1 and wr1, nor the bw-vscan01 scanner of ac1. The tune lab's threshold is 10 failures and 10
// accounts, not the 25-failure rule in ac1; the EQL inspect lab is a net.exe to 4732 sequence, not the
// spray sequence of qf2; the spotdiff uses adm_* accounts, not svc_* (qf1) or the quoted host pattern bw-ehr-* of q3
// as a question.

export const ELASTIC_STACK_INVESTIGATION: RoomExperience = {
  roomId: "elastic-stack-investigation",
  codename: "Operation Clear Glass",
  theme: "siem",
  handler: { name: "Mira Okonkwo", role: "SIEM Lead, Brightwater Clinics" },
  briefing: [
    "Brightwater Clinics. Eleven clinics, one hospital wing, and every Windows server reporting to an Elastic cluster.",
    "The stack is new. The analysts know Kusto from their last job, and Kibana's query bar keeps telling them no.",
    "Mira Okonkwo built the pipelines and the first rules. She needs people who can read an ECS document, filter Discover without fooling themselves, and follow a lead from one value to the next.",
    "Learn where the data comes from, how to ask for it in three languages, how to see it in Lens, how Elastic Security turns it into alerts, and how to run a hunt from a hypothesis to a written record.",
  ],
  mission: "Trace a Windows event into a data stream, read ECS documents, filter Discover with KQL and Lucene, write EQL and ES|QL, build four detection views in Lens, triage Elastic Security alerts, and hunt a spray that became admin rights.",
  estimate: "~100 min",
  look: { primary: "#38bdf8", secondary: "#facc15", warn: "#f472b6" },
  scene: "facilityelasticstackinvestigation",
  layout: "facility",
  stations: [
    {
      id: "intake",
      label: "Where the Data Comes From",
      topic: "Beats, Elastic Agent, Fleet, Logstash, ingest pipelines, data streams and ILM",
      tagline: "Every event takes a road; know the road before you trust the silence",
      building: "factory",
      taskIds: ["es-r1", "es-q1"],
    },
    {
      id: "ecs",
      label: "One Name per Field",
      topic: "ECS fields, winlog.event_data, 4624, 4625, 4720, 4732, Status and SubStatus",
      tagline: "Read a Windows document the way the pipeline wrote it",
      building: "archive",
      taskIds: ["es-r2", "es-la1"],
    },
    {
      id: "discover",
      label: "Discover",
      topic: "Data views, time picker, field list, filters, pinned versus regular filters",
      tagline: "Four controls decide what you see",
      building: "office",
      taskIds: ["es-r3", "es-q2"],
    },
    {
      id: "kql",
      label: "The Query Bar",
      topic: "Kibana KQL: values, booleans, wildcards, ranges, exists, nested fields; Lucene",
      tagline: "Not Kusto: a filter language with its own traps",
      building: "lab",
      taskIds: ["es-r4", "es-qf1", "es-q3"],
    },
    {
      id: "eql",
      label: "Order and Numbers",
      topic: "EQL queries and sequences, ES|QL pipes and STATS, the three KQLs",
      tagline: "Sequences for order, pipes for counts",
      building: "control",
      taskIds: ["es-r5", "es-qf2", "es-q4"],
    },
    {
      id: "lens",
      label: "Lens and Dashboards",
      topic: "Failed logons per user, disabled accounts, service-account RDP, local group changes",
      tagline: "Four views every Windows estate needs",
      building: "wing",
      taskIds: ["es-r6", "es-f1", "es-qf3"],
    },
    {
      id: "security",
      label: "Elastic Security",
      topic: "Rule types, schedule and look-back, exceptions, alert triage, Timeline",
      tagline: "From rule to alert to verdict",
      building: "emergency",
      taskIds: ["es-r7", "es-m1", "es-cv1", "es-ac1", "es-ac2", "es-la2"],
    },
    {
      id: "hunt",
      label: "The Hunt",
      topic: "Hypothesis, ES|QL counts, KQL pivots, EQL sequence, record and rule",
      tagline: "One value carried from each answer to the next question",
      building: "vault",
      taskIds: ["es-r8", "es-o1", "es-wr1"],
      boss: true,
    },
  ],
  briefings: {
    "es-r1": [
      {
        kind: "sequence",
        title: "Follow One Event In",
        hints: [
          "Use the reading's components section: an event is written, collected, optionally relayed, parsed, stored, then read.",
          "Parsing into ECS happens in the ingest pipeline before storage; Discover is always the last stop, reading through a data view.",
        ],
        teaches: "Ordering the hops a Windows event takes into Elastic: event log, agent, optional Logstash, ingest pipeline, data stream, Discover. It practices the reading's components and ingest pipelines. Analysts walk this order when an event is missing or its fields look wrong, to find where it was lost or changed.",
        primer: {
          title: "Collect, Parse, Store, Read",
          points: [
            "Elastic Agent or Winlogbeat reads the Windows channel and ships the event.",
            "Logstash is optional; an ingest pipeline in Elasticsearch parses the event into ECS fields.",
            "The document lands in a data stream such as logs-system.security-default, and Discover reads it through a data view.",
          ],
        },
        prompt: "At 03:40 a teacher on bw-lab-07 mistypes a password. Tap the steps in the order that failed logon travels until Mira can read it in Discover.",
        items: [
          { id: "d", text: "The System integration's ingest pipeline adds event.action and winlog.logon.* fields", note: "Parsing happens inside Elasticsearch, just before the document is stored." },
          { id: "a", text: "Windows writes event 4625 to the Security log on bw-lab-07", note: "The source of truth is the local event log." },
          { id: "f", text: "Discover shows it through the data view logs-*", note: "The data view's pattern decides whether this data stream is searched at all." },
          { id: "b", text: "Elastic Agent's System integration reads the Security channel", note: "The agent's policy, set in Fleet, says which channels to read." },
          { id: "e", text: "The document is written to logs-system.security-default, in its current .ds- backing index", note: "The data stream name is type-dataset-namespace." },
          { id: "c", text: "The agent sends the event to Elasticsearch", note: "Agent can send straight to Elasticsearch; Logstash is optional." },
        ],
        order: ["a", "b", "c", "d", "e", "f"],
        doneNote: "Log, agent, transport, pipeline, data stream, data view. When an event is missing, walk the same road and ask at each step whether it got that far.",
      },
      {
        kind: "sort",
        title: "Which Component Did That?",
        hints: [
          "Use the reading's components table and ask what kind of work each job is: storing, showing, collecting, managing agents, or transforming.",
          "Remember which tier is optional, and that parsing can happen inside Elasticsearch itself.",
        ],
        teaches: "Naming the Elastic component behind each job: Elasticsearch, Kibana, Elastic Agent and Fleet, Beats, Logstash or an ingest pipeline. It practices the reading's components table. Analysts and engineers need this map to know which component to check when data is late, missing or mis-parsed.",
        primer: {
          title: "Who Does What",
          points: [
            "Elasticsearch stores and searches; Kibana is the interface, including Elastic Security.",
            "Elastic Agent collects, managed centrally by Fleet; Beats are single-purpose shippers.",
            "Logstash is an optional processing tier; ingest pipelines parse inside Elasticsearch.",
          ],
        },
        prompt: "Mira's change log mentions eight jobs. Sort each into the component that does it.",
        buckets: [
          { id: "collect", label: "Collects on the host (Beats, Elastic Agent)" },
          { id: "manage", label: "Manages agents centrally (Fleet)" },
          { id: "shape", label: "Transforms in flight (Logstash, ingest pipeline)" },
          { id: "store", label: "Stores and ages data (Elasticsearch, ILM)" },
        ],
        items: [
          { id: "i1", text: "Winlogbeat reads the Sysmon channel on bw-lab-02", bucket: "collect", why: "A Beat runs on the host and reads its event logs." },
          { id: "i2", text: "An agent policy adds the Windows integration to 40 servers at once", bucket: "manage", why: "Policies are assigned and changed from Fleet." },
          { id: "i3", text: "A geoip processor adds source.geo.country_name", bucket: "shape", why: "geoip is an ingest pipeline processor." },
          { id: "i4", text: "A dissect filter splits a syslog line into fields", bucket: "shape", why: "dissect is a Logstash filter (and an ingest processor)." },
          { id: "i5", text: "The logs policy rolls over to a new backing index at 50 GB", bucket: "store", why: "Rollover is an ILM action on the data stream." },
          { id: "i6", text: "Indices older than 180 days are deleted", bucket: "store", why: "The ILM delete phase sets how far back you can ever search." },
          { id: "i7", text: "Fleet shows bw-lab-09's agent as Unhealthy", bucket: "manage", why: "Agent health is reported in Fleet." },
          { id: "i8", text: "Elastic Agent tails C:\\inetpub\\logs on the clinic web server", bucket: "collect", why: "Reading files on the host is collection." },
        ],
      },
    ],
    "es-r2": [
      {
        kind: "anatomy",
        title: "Read an ECS Logon Document",
        hints: [
          "Read the event fields first, then the who, where and from where, then the winlog detail.",
          "Ask which field answers each question: what happened, did it work, which account, which host, from which address, and how the logon was made.",
        ],
        teaches: "Reading a Windows logon as an ECS document in Discover: event.code, event.action, event.outcome, user, host, source and the winlog fields that keep Windows detail. It practices the reading's everyday ECS fields. Analysts read documents like this before filtering, to know which field answers which question.",
        primer: {
          title: "ECS Names, Windows Detail",
          points: [
            "event.code holds the Windows event ID as text; event.action and event.outcome say what happened and whether it worked.",
            "user.name, host.name and source.ip say who, where and from where.",
            "winlog.* keeps Windows' own fields, such as the logon type, for detail ECS does not name.",
          ],
        },
        prompt: "Mira expands a 4624 from the teaching wing in Discover's JSON view. Scan each field and learn what it answers.",
        source: "Discover · JSON view · logs-system.security-default",
        fields: [
          { key: "@timestamp", value: "2026-11-16T07:58:12.304Z", label: "When", note: "Stored in UTC. Discover shows it in your browser's zone unless dateFormat:tz says otherwise." },
          { key: "event.code", value: "\"4624\"", label: "Which event", note: "A keyword: compare it with exact values, never with > or <." },
          { key: "event.action", value: "logged-in", label: "Readable action", note: "Set by the pipeline. 4625 becomes logon-failed, 4732 added-member-to-group." },
          { key: "event.outcome", value: "success", label: "Result", note: "success, failure or unknown, the same across every source." },
          { key: "host.name", value: "bw-lab-07", label: "Where it was written", note: "The machine that received the logon, not where the user sat." },
          { key: "user.name", value: "k.osei", label: "Who logged on", note: "On 4624 and 4625 this is the target account." },
          { key: "source.ip", value: "127.0.0.1", label: "From where", note: "Copied from IpAddress. On a keyboard logon Windows writes 127.0.0.1 or -, so the address only means something on network and Remote Desktop logons." },
          { key: "winlog.event_data.LogonType", value: "\"2\"", label: "How (number)", note: "2 interactive at the keyboard, 3 network, 10 Remote Desktop." },
          { key: "winlog.logon.type", value: "Interactive", label: "How (text)", note: "The pipeline's readable version of LogonType." },
          { key: "winlog.logon.id", value: "0x3e1a77", label: "Session ID", note: "Ties later events of this session together through SubjectLogonId." },
        ],
        summary: "k.osei logged on at the keyboard of bw-lab-07 at 07:58 UTC, session 0x3e1a77. ECS answered who, where, when and what; winlog told you how.",
      },
      {
        kind: "match",
        title: "Windows Name to ECS Name",
        hints: [
          "Use the reading's mapped-events tables: some Windows fields are renamed to ECS, others are kept under winlog.",
          "Ask whether the field is a common idea such as account, host or address, or Windows-only detail such as a logon type or a failure code.",
        ],
        teaches: "Mapping Windows event fields to the ECS and winlog fields an Elastic document stores them in. It practices the reading's 'four events, mapped' section. Analysts need this to search by ECS names while still recognizing the Windows field the original event used.",
        primer: {
          title: "Renamed or Kept",
          points: [
            "Common ideas get ECS names: the target account becomes user.name, the IP becomes source.ip.",
            "Windows-only detail stays under winlog.event_data or winlog.logon with the Windows name.",
            "Failure reasons are kept as Windows codes, Status and SubStatus.",
          ],
        },
        prompt: "The pipeline renames and copies Windows fields. Match each Windows field to where you find it in an Elastic document.",
        pairs: [
          { id: "m1", left: "EventID 4625", right: "event.code", why: "The source's own event ID, kept as a keyword." },
          { id: "m2", left: "IpAddress on a 4624", right: "source.ip", why: "The address the logon came from." },
          { id: "m3", left: "TargetUserName on a 4625", right: "user.name", why: "On logon events the target account is the user." },
          { id: "m4", left: "TargetUserName on a 4732", right: "group.name", why: "On a group change the target is the group." },
          { id: "m5", left: "LogonType 10", right: "winlog.logon.type RemoteInteractive", why: "The pipeline's text for the number." },
          { id: "m6", left: "FailureReason %%2313", right: "winlog.logon.failure.reason", why: "The pipeline turns the code into text: Unknown user name or bad password." },
        ],
      },
    ],
    "es-r3": [
      {
        kind: "trace",
        title: "Pivot Through Discover",
        hints: [
          "Read the alert's account, host and time first, then turn each step's question into one filter.",
          "Set the time range before filtering, and open the document when the table does not show the field you need.",
        ],
        teaches: "Following an alert through Discover one filter at a time: from the alert's account and host to what happened before and after. It practices the reading's data views, time picker, field list and filters. Tier 1 and 2 analysts pivot this way on almost every Elastic Security alert.",
        primer: {
          title: "One Question per Filter",
          points: [
            "Set the time range around the alert first; every answer is bounded by it.",
            "Add one filter per question: the account, then the host, then the event code.",
            "Open the document to read fields the table does not show.",
          ],
        },
        prompt: "An alert says svc_report opened a Remote Desktop session on bw-lab-03. Mira wants you to follow it in Discover, one filter at a time. Each step is a new query; click the row that answers it.",
        lead: "Alert at 03:02 UTC on 16 November: RDP by service account, user.name svc_report, host.name bw-lab-03.",
        steps: [
          {
            id: "t1",
            ask: "Filter: event.code : \"4624\" and host.name : \"bw-lab-03\". Which row is the alert's logon?",
            source: "Discover · logs-system.security-* · 16 Nov 02:00 to 04:00 UTC",
            columns: ["@timestamp", "user.name", "source.ip", "winlog.logon.type", "winlog.logon.id"],
            rows: [
              ["2026-11-16 02:10:44", "SYSTEM", "-", "Service", "0x3e7"],
              ["2026-11-16 02:31:09", "svc_report", "10.30.8.40", "Network", "0x2c41a0"],
              ["2026-11-16 03:02:41", "svc_report", "10.30.61.18", "RemoteInteractive", "0x2d9fb2"],
              ["2026-11-16 03:15:02", "svc_report", "10.30.8.40", "Network", "0x2db004"],
            ],
            answer: 2,
            why: "Only the 03:02:41 row is a RemoteInteractive (type 10) logon. The Network rows from 10.30.8.40 are the report server reading shares, which is the account's normal job.",
            learned: "svc_report RDP from 10.30.61.18, session 0x2d9fb2",
          },
          {
            id: "t2",
            ask: "Pivot to the source: source.ip : \"10.30.61.18\" and event.code : (\"4624\" or \"4625\"). Which row shows the first successful logon as svc_report from that address?",
            source: "Discover · logs-system.security-* · 16 Nov 02:00 to 04:00 UTC",
            columns: ["@timestamp", "host.name", "event.code", "user.name", "winlog.event_data.SubStatus"],
            rows: [
              ["2026-11-16 02:47:13", "bw-lab-fs", "4625", "svc_print", "0xc000006a"],
              ["2026-11-16 02:47:20", "bw-lab-fs", "4625", "svc_report", "0xc000006a"],
              ["2026-11-16 02:48:02", "bw-lab-fs", "4624", "svc_report", "-"],
              ["2026-11-16 03:02:41", "bw-lab-03", "4624", "svc_report", "-"],
            ],
            answer: 2,
            why: "02:48:02 is the first 4624 for svc_report from 10.30.61.18, on the file server, after a wrong-password failure (0xc000006a) for svc_print and for svc_report itself. The 03:02:41 row is the RDP logon you started from.",
            learned: "10.30.61.18 guessed svc_print and svc_report, then got in on bw-lab-fs",
          },
          {
            id: "t3",
            ask: "Pivot to the session: host.name : \"bw-lab-03\" and winlog.event_data.SubjectLogonId : \"0x2d9fb2\". Which row is a change to a group?",
            source: "Discover · logs-system.security-* · 16 Nov 03:00 to 04:00 UTC",
            columns: ["@timestamp", "event.code", "event.action", "winlog.event_data.TargetUserName", "winlog.event_data.MemberSid"],
            rows: [
              ["2026-11-16 03:04:10", "4798", "group-membership-enumerated", "Administrator", "-"],
              ["2026-11-16 03:05:37", "4732", "added-member-to-group", "Remote Desktop Users", "S-1-5-21-1460385762-2290011934-3176452017-1105"],
              ["2026-11-16 03:09:52", "4688", "created-process", "-", "-"],
            ],
            answer: 1,
            why: "4732 at 03:05:37 added a member to the local Remote Desktop Users group in the same session. 4798 only enumerated a user's group membership, and 4688 is a process start.",
            learned: "Session 0x2d9fb2 added SID ...-1105 to Remote Desktop Users on bw-lab-03",
          },
        ],
      },
    ],
    "es-r4": [
      {
        kind: "hunt",
        title: "Build the Filter in Discover",
        hints: [
          "Build the clause the step asks for, and read what Discover returns before moving on.",
          "Check quoting, wildcards and the grouping of and with or, as the reading's KQL section warns.",
        ],
        teaches: "Building a KQL filter clause by clause and seeing what each clause really returns. It practices the reading's KQL basics, value lists, wildcards and grouping. Analysts write queries like this in Discover and in Custom query detection rules.",
        primer: {
          title: "KQL in the Query Bar",
          points: [
            "field : value matches; quoted values are exact phrases; a value list in parentheses means any of them.",
            "A wildcard only works unquoted.",
            "and binds tighter than or, so group mixed conditions with parentheses.",
          ],
        },
        prompt: "Mira wants every network logon failure against an admin-style account in the teaching wing. Build the KQL one clause at a time; Discover shows what each line really returns.",
        language: "KQL",
        console: "Discover · data view logs-system.security-* · Kibana Query Language",
        start: "logs-system.security-default",
        goal: "Failed network logons for accounts that start with adm_",
        tables: [
          {
            name: "logs-system.security-default",
            note: "Windows Security documents from the teaching wing, 15 November.",
            columns: ["@timestamp", "event.code", "user.name", "source.ip", "winlog.logon.type", "host.name"],
            rows: [
              ["2026-11-15T21:02:11Z", "4625", "adm_kosei", "10.30.62.40", "Network", "bw-lab-fs"],
              ["2026-11-15T21:02:14Z", "4625", "adm_tmalik", "10.30.62.40", "Network", "bw-lab-fs"],
              ["2026-11-15T21:02:19Z", "4625", "j.ruiz", "10.30.62.40", "Network", "bw-lab-fs"],
              ["2026-11-15T21:03:40Z", "4625", "adm_kosei", "127.0.0.1", "Interactive", "bw-lab-07"],
              ["2026-11-15T21:05:02Z", "4624", "adm_tmalik", "10.30.5.10", "RemoteInteractive", "bw-lab-03"],
              ["2026-11-15T21:06:33Z", "4625", "svc_print", "10.30.62.40", "Network", "bw-lab-fs"],
              ["2026-11-15T21:07:15Z", "4625", "adm_backup", "10.30.62.40", "Network", "bw-lab-dc"],
              ["2026-11-15T21:09:48Z", "4624", "j.ruiz", "127.0.0.1", "Interactive", "bw-lab-09"],
            ],
          },
        ],
        rungs: [
          {
            id: "h1",
            ask: "Keep only failed logons.",
            choices: [
              { id: "a", text: "event.code : \"4625\"", right: true, why: "4625 is the failed logon event, and event.code is a keyword, so the quoted value matches exactly.", apply: { op: "where", col: "event.code", test: "eq", value: "4625" } },
              { id: "b", text: "event.code : \"4624\"", why: "4624 is a successful logon: this keeps exactly the rows you do not want.", apply: { op: "where", col: "event.code", test: "eq", value: "4624" } },
              { id: "c", text: "event.outcome : \"failure\"", why: "A good idea in a real cluster, but this teaching data view has no event.outcome field, so the query quietly returns nothing. Check the field list before you query a field.", apply: { op: "where", col: "event.outcome", test: "eq", value: "failure" } },
            ],
          },
          {
            id: "h2",
            ask: "Keep network logons only.",
            choices: [
              { id: "a", text: "and winlog.logon.type : \"Network\"", right: true, why: "The pipeline writes the text Network for logon type 3, and keyword values match with their exact case.", apply: { op: "where", col: "winlog.logon.type", test: "eq", value: "Network" } },
              { id: "b", text: "and winlog.logon.type : \"network\"", why: "winlog.logon.type is a keyword, so the comparison is case-sensitive: network in lower case matches nothing.", apply: { op: "where", col: "winlog.logon.type", test: "eq", value: "network" } },
              { id: "c", text: "and winlog.logon.type : \"3\"", why: "The number 3 lives in winlog.event_data.LogonType. winlog.logon.type holds the text, so 3 matches nothing here.", apply: { op: "where", col: "winlog.logon.type", test: "eq", value: "3" } },
            ],
          },
          {
            id: "h3",
            ask: "Keep accounts whose names start with adm_.",
            choices: [
              { id: "a", text: "and user.name : adm_*", right: true, why: "An unquoted wildcard matches every value that starts with adm_.", apply: { op: "where", col: "user.name", test: "startswith", value: "adm_" } },
              { id: "b", text: "and user.name : \"adm_*\"", why: "In quotes the asterisk is a literal character: KQL looks for an account named adm_* and finds none.", apply: { op: "where", col: "user.name", test: "eq", value: "adm_*" } },
              { id: "c", text: "and user.name : ADM_*", why: "user.name is a case-sensitive keyword, so ADM_ in capitals matches none of the lower case account names.", apply: { op: "where", col: "user.name", test: "eq", value: "ADM_*" } },
            ],
          },
        ],
        expect: 3,
        lesson: "Three clauses, three traps: the right event code, the exact case of a keyword value, and a wildcard left unquoted. The three rows left all come from 10.30.62.40 and hit two different servers, which is the next pivot.",
      },
      {
        kind: "intercept",
        title: "Run It or Rewrite It?",
        seconds: 0,
        teaches: "Judging whether a query typed into Kibana's query bar will really return what its author meant: quoted wildcards, ungrouped and/or, ranges on keyword fields, lower-case Lucene operators and exists checks. It practices the reading's KQL traps and its KQL and Lucene table. Analysts check their own queries this way before trusting an empty Discover page.",
        hints: [
          "Read the intent written under each query, then read the query as Kibana will, character by character.",
          "Check the reading's traps one by one: is a wildcard inside quotes, are and and or grouped, is a range used on a keyword field, and in Lucene are the operators upper case?"
        ],
        primer: {
          title: "The Traps in the Query Bar",
          points: [
            "A wildcard only works unquoted: inside quotes it is searched as a literal star.",
            "and binds tighter than or, so mixed conditions need parentheses.",
            "A range on a keyword field such as event.code compares alphabetically, not as numbers.",
            "Lucene needs upper-case AND, OR and NOT, and uses _exists_ where KQL uses field : *."
          ]
        },
        prompt: "Mira's colleague pasted candidate queries for the teaching wing. Under each one is what it is meant to find. Let it run if it does that, or stop it if it would quietly return something else. There is no clock: read each one properly.",
        protect: "the teaching wing hunt",
        blockLabel: "Rewrite it",
        passLabel: "Run it",
        items: [
          { id: "q1", text: "user.name : adm_*", sub: "KQL · every account whose name starts with adm_", bad: false, why: "An unquoted wildcard on the name field: adm_tmalik, adm_lee and the rest." },
          { id: "q2", text: "user.name : \"adm_*\"", sub: "KQL · every account whose name starts with adm_", bad: true, why: "Quoted, the star is literal text, so this looks for an account named exactly adm_* and returns nothing." },
          { id: "q3", text: "event.code : 4625 and source.ip : 10.30.62.0/24", sub: "KQL · failed logons from the lab subnet", bad: false, why: "An IP field accepts CIDR in KQL, and both conditions must hold." },
          { id: "q4", text: "event.code : 4625 or event.code : 4771 and source.ip : 10.30.62.40", sub: "KQL · failed logons of either kind, from one host", bad: true, why: "and binds tighter than or, so every 4625 from anywhere comes back. Wrap the two codes in parentheses." },
          { id: "q5", text: "event.code > 4700", sub: "KQL · event IDs above 4700", bad: true, why: "event.code is a keyword field, so the comparison is alphabetical and 5156 or 800 land on the wrong side. Use a value list instead." },
          { id: "q6", text: "not user.target.name : *", sub: "KQL · documents where the pipeline never set user.target.name", bad: false, why: "field : * means the field exists, so not finds the documents that lack it." },
          { id: "q7", text: "event.code:4625 and user.name:k.osei", sub: "Lucene · failed logons for k.osei", bad: true, why: "Lucene operators must be upper case. A lower-case and is searched as a word, so the result is not the intersection you meant." },
          { id: "q8", text: "source.port:[49152 TO 65535]", sub: "Lucene · connections from a dynamic client port", bad: false, why: "Lucene's range syntax with square brackets includes both ends." },
          { id: "q9", text: "user.name:/svc_[a-z]+/", sub: "Lucene · service accounts made of letters after svc_", bad: false, why: "Lucene supports regular expressions between slashes; KQL does not." },
          { id: "q10", text: "_exists_:user.target.name", sub: "KQL · documents that have user.target.name", bad: true, why: "_exists_ is Lucene syntax. In KQL the same test is user.target.name : *." }
        ],
        lesson: "A query that runs without an error can still answer a different question. Read every query for the four traps: quoted wildcards, ungrouped and/or, ranges on keyword fields, and the wrong language's syntax. An empty or tidy result is only trustworthy after that check."
      },
      {
        kind: "spotdiff",
        title: "Review the Saved Queries",
        hints: [
          "Compare each copied query with the original, line by line, for changes that alter the result.",
          "Quotes around a wildcard, missing parentheses and a range on a keyword field change meaning; spacing and term order do not.",
        ],
        teaches: "Comparing two copies of saved queries and spotting the lines whose meaning changed. It practices the reading's KQL traps and saved queries. Analysts review shared queries this way after a migration or a copy between spaces, before relying on them in a case.",
        primer: {
          title: "Same Text, Different Meaning",
          points: [
            "Quoting a wildcard turns it into literal text.",
            "Dropping parentheses changes how and and or combine.",
            "A range on a keyword field compares alphabetically. Spacing and the order of terms joined by and do not change the result.",
          ],
        },
        prompt: "A colleague copied Mira's saved queries into a new space by hand. Compare the copies line by line and tap every line whose meaning changed. Some differences are harmless.",
        goodTitle: "Mira's saved queries",
        suspectTitle: "The copies in the new space",
        good: [
          "KQL     event.code : \"4625\" and source.ip : 10.30.62.0/24",
          "KQL     user.name : adm_*",
          "KQL     event.code : (\"4732\" or \"4733\")",
          "KQL     not winlog.logon.type : \"Network\"",
          "Lucene  event.code:4625 AND user.name:adm_*",
          "KQL     event.code : \"4624\" and host.name : \"bw-lab-03\"",
          "KQL     user.target.name : *",
          "KQL     event.code : \"4624\" and (winlog.logon.type : \"RemoteInteractive\" or winlog.logon.type : \"Interactive\")",
        ],
        suspect: [
          "KQL     event.code : \"4625\" and source.ip : 10.30.62.0/24",
          "KQL     user.name : \"adm_*\"",
          "KQL     event.code : (\"4732\" OR \"4733\")",
          "KQL     not winlog.logon.type : \"Network\"",
          "Lucene  event.code:4625 and user.name:adm_*",
          "KQL     event.code:\"4624\" and host.name:\"bw-lab-03\"",
          "KQL     user.target.name : \"\"",
          "KQL     event.code : \"4624\" and winlog.logon.type : \"RemoteInteractive\" or winlog.logon.type : \"Interactive\"",
        ],
        diffs: [
          { line: 1, why: "Quoting the wildcard turns it into a literal asterisk: the copy searches for an account literally named adm_*." },
          { line: 4, why: "Lucene operators must be upper case. A lower case and is searched as a word, so the copy matches different documents." },
          { line: 6, why: "\"\" looks for an empty value. The original : * means the field exists, which is a different set of documents." },
          { line: 7, why: "Without the parentheses, and binds tighter than or: the copy returns every Interactive event of any code, not only 4624 logons." },
        ],
        decoys: [
          { line: 2, why: "KQL operators are case-insensitive, so OR and or mean the same thing." },
          { line: 5, why: "Spaces around the colon do not matter in KQL." },
        ],
        lesson: "Four copies broke for four reasons that look like typing details: a quoted wildcard, a lower case Lucene operator, an empty string for exists, and lost parentheses. Read queries for meaning, not for shape.",
        hud: "Tap each copy whose meaning changed",
      },
    ],
    "es-r5": [
      {
        kind: "inspect",
        title: "Read an EQL Sequence",
        hints: [
          "Open the sequence keyword first: what field ties the steps together?",
          "Then read the window and each event line in order, and what would end the sequence early.",
        ],
        teaches: "Reading an EQL sequence part by part: the join key, the time window and each event in order. It practices the reading's EQL events and sequences. Analysts and detection engineers use sequences to prove that one event really followed another for the same user or host.",
        primer: {
          title: "Order, Key, Window",
          points: [
            "sequence by a field ties every step to the same value, such as the same user.",
            "with maxspan sets how close together the steps must be.",
            "Each bracketed line is one event in order; until can end the sequence early.",
          ],
        },
        prompt: "Mira saved this correlation in Timeline's Correlation tab for the teaching wing. Open each part and learn what it does.",
        artifact: "Timeline · Correlation tab · EQL",
        items: [
          { id: "q1", text: "sequence by host.name with maxspan=5m", tag: "Join and window", tone: "info", note: "Both steps must happen on the same host.name, and the whole sequence must fit in 5 minutes." },
          { id: "q2", text: "[process where process.name == \"net.exe\" and process.args : \"localgroup\"]", tag: "Step 1", tone: "info", note: "process is the event category. == is case-sensitive; : is case-insensitive and allows wildcards." },
          { id: "q3", text: "[iam where event.code == \"4732\"]", tag: "Step 2", tone: "warn", note: "A member added to a local group, after step 1, on the same host." },
          { id: "q4", text: "until [authentication where event.code == \"4634\"]", tag: "Expiry", tone: "trust", note: "If a logoff happens between the steps, the sequence is abandoned." },
          { id: "q5", text: "| head 20", tag: "Pipe", tone: "trust", note: "EQL's pipes are only head and tail: there is no aggregation in EQL." },
        ],
      },
      {
        kind: "reader",
        title: "Read an ES|QL Result",
        hints: [
          "Read the query above the table first: which column was counted, and how was it sorted?",
          "Separate the column that counts failures from the column that counts different accounts before answering.",
        ],
        teaches: "Reading an ES|QL statistics table and answering from it: which source tried the most accounts, and which merely failed the most. It practices the reading's ES|QL pipes and statistics. Analysts start a hunt with a table like this before pivoting into individual events.",
        primer: {
          title: "Counts Are Not Accounts",
          points: [
            "FROM picks the data, WHERE filters, STATS ... BY groups and counts, SORT orders the rows.",
            "COUNT counts rows; COUNT_DISTINCT counts different values.",
            "Read the column the query sorted by, and the one it did not.",
          ],
        },
        prompt: "Mira ran an ES|QL count over the teaching wing for 15 November. Read the result table and answer from it.",
        source: "Discover · ES|QL · 15 Nov 2026 00:00 to 23:59 UTC",
        header: [
          "FROM logs-system.security-* | WHERE event.code == \"4625\" | STATS failures = COUNT(*), accounts = COUNT_DISTINCT(user.name) BY source.ip | SORT accounts DESC",
          "source.ip       failures   accounts",
        ],
        lines: [
          "10.30.62.40     27         19",
          "10.30.60.55     11         11",
          "10.30.60.21     44         1",
          "10.30.5.10      6          3",
          "10.30.61.70     3          2",
        ],
        notes: {
          0: "Most distinct accounts: 19 accounts from one source is the shape of a spray.",
          1: "11 failures, every one against a different account. Fewer than the top row, but still a spray shape worth a look.",
          2: "The most failures but a single account: a device with a stale password, or a brute force on one account. Not a spray.",
          3: "The IT jump host with a few failures across three admin accounts: normal noise until shown otherwise.",
          4: "Three failures over two accounts: a person mistyping.",
        },
        objectives: [
          { id: "o1", type: "line", task: "Tap the source that tried the most different accounts.", hint: "Read the accounts column, not failures.", answer: [0], why: "COUNT_DISTINCT(user.name) is 19 for 10.30.62.40, the highest. The query already sorted by accounts." },
          { id: "o2", type: "value", task: "Type the number of failures from the source with the most failures.", hint: "Find the largest value in the failures column.", answer: ["44"], why: "10.30.60.21 has 44 failures but only one account, which is why sorting by failures would mislead you." },
          { id: "o3", type: "count", task: "How many sources tried 10 or more different accounts?", hint: "Count rows whose last number is 10 or more.", answer: 2, match: "\\s(1\\d|[2-9]\\d)$", why: "10.30.62.40 (19) and 10.30.60.55 (11). In a rule you would write WHERE accounts >= 10." },
        ],
        lesson: "ES|QL gives you numbers Kibana KQL cannot: counts and distinct counts per value. Sort by the measure that matches the attack you are looking for.",
      },
    ],
    "es-r6": [
      {
        kind: "worksheet",
        title: "Build the Chart by Hand",
        hints: [
          "Bucket the table's rows by the chart's time interval before counting anything.",
          "Apply the chart's filters first, then count per bucket, and split by the breakdown field only where the question asks.",
        ],
        teaches: "Working out what a Lens chart of failed logons will show before Lens draws it. It practices the reading's Lens building blocks and its first detection use case. Analysts sanity-check dashboards this way, so a chart that looks quiet is not trusted blindly.",
        primer: {
          title: "Buckets and Breakdowns",
          points: [
            "The horizontal axis buckets time into intervals; each bar counts the documents in its bucket.",
            "A breakdown splits each bar by a field, such as user.name.",
            "Filters on the chart remove documents before anything is counted.",
          ],
        },
        prompt: "Before Lens draws it, work out what the failed-logon chart for the teaching wing will show. The table lists every 4625 between 06:00 and 09:00 UTC on 16 November.",
        caption: "logs-system.security-* · event.code : \"4625\" · 16 Nov 2026 06:00 to 09:00 UTC",
        columns: ["@timestamp", "user.name", "source.ip", "host.name"],
        rows: [
          ["2026-11-16 06:12:04", "k.osei", "10.30.60.21", "bw-lab-07"],
          ["2026-11-16 06:12:31", "k.osei", "10.30.60.21", "bw-lab-07"],
          ["2026-11-16 07:03:10", "adm_kosei", "10.30.62.40", "bw-lab-fs"],
          ["2026-11-16 07:03:12", "adm_tmalik", "10.30.62.40", "bw-lab-fs"],
          ["2026-11-16 07:03:15", "j.ruiz", "10.30.62.40", "bw-lab-fs"],
          ["2026-11-16 07:03:17", "svc_print", "10.30.62.40", "bw-lab-fs"],
          ["2026-11-16 07:03:20", "p.lund", "10.30.62.40", "bw-lab-fs"],
          ["2026-11-16 07:41:55", "k.osei", "10.30.60.21", "bw-lab-07"],
          ["2026-11-16 08:20:02", "t.berg", "10.30.60.33", "bw-lab-09"],
          ["2026-11-16 08:20:40", "t.berg", "10.30.60.33", "bw-lab-09"],
          ["2026-11-16 08:21:13", "t.berg", "10.30.60.33", "bw-lab-09"],
        ],
        questions: [
          { id: "w1", q: "With a 1 hour date histogram, how tall is the 07:00 bar (Count of records)?", hint: "Count the rows from 07:00:00 to 07:59:59.", answer: ["6"], why: "Five rows at 07:03 plus k.osei at 07:41: six failures in that hour." },
          { id: "w2", q: "In the 07:00 bar, broken down by Top 10 values of user.name, how many different colors will you see?", hint: "Count distinct user names in the 07:00 hour.", answer: ["6"], why: "adm_kosei, adm_tmalik, j.ruiz, svc_print, p.lund and k.osei: six accounts. Many thin segments in one bar is the spray shape." },
          { id: "w3", q: "In the table panel (Top values of source.ip, Unique count of user.name), what is the unique count for 10.30.62.40?", hint: "Count the distinct accounts that source tried.", answer: ["5"], why: "Five different accounts in ten seconds from one source: a spray in miniature." },
          { id: "w4", q: "Which user.name forms the tallest single-color segment in the 08:00 bar?", hint: "Look at who failed in the 08:00 hour.", answer: ["t.berg"], why: "t.berg failed three times from one workstation: one person, one account, most likely a mistyped password." },
        ],
      },
    ],
    "es-r7": [
      {
        kind: "tune",
        title: "Set the Threshold Rule",
        hints: [
          "Two dials: the minimum number of failures per source, and the minimum number of unique users.",
          "Find the busiest ordinary source and the smallest real spray in the data, and place the unique-user dial between them.",
        ],
        teaches: "Setting a threshold rule's minimum unique users per source so it catches sprays without firing on ordinary failures. It practices the reading's rule types, schedule and noise controls. Detection engineers tune Elastic threshold rules this way against last week's data before enabling them.",
        primer: {
          title: "Threshold With Cardinality",
          points: [
            "A threshold rule groups by a field, here source.ip, and needs a minimum count.",
            "Cardinality adds a minimum number of unique values, such as unique user.name.",
            "Set the unique-user floor above the busiest normal source and below the smallest real spray.",
          ],
        },
        prompt: "Mira is building a threshold rule over 4625, grouped by source.ip, with a minimum number of unique user.name values. Set the two dials, deploy, and see which sources it would have alerted on in last week's teaching wing data. Catch all three sprays with no false alarms.",
        eventColumn: "Source (last week, worst 5 minutes)",
        dials: [
          { id: "fails", label: "Failed logons (count)", short: "count", min: 1, max: 60, step: 1, start: 25 },
          { id: "accts", label: "Unique user.name values", short: "unique", min: 1, max: 30, step: 1, start: 1 },
        ],
        mode: "all",
        events: [
          { id: "e1", label: "10.30.62.40 (lab PC 40)", bad: true, values: { fails: 30, accts: 28 } },
          { id: "e2", label: "10.30.60.55 (lab PC 55)", bad: true, values: { fails: 12, accts: 12 } },
          { id: "e3", label: "10.30.61.12 (lab PC 12)", bad: true, values: { fails: 45, accts: 20 } },
          { id: "e4", label: "10.30.60.21 (k.osei's phone mail client)", bad: false, values: { fails: 60, accts: 1 } },
          { id: "e5", label: "10.30.70.16 (lab scanner)", bad: false, values: { fails: 58, accts: 1 } },
          { id: "e6", label: "10.30.5.10 (IT jump host)", bad: false, values: { fails: 6, accts: 3 } },
          { id: "e7", label: "10.30.9.4 (new-starter script)", bad: false, values: { fails: 8, accts: 8 } },
        ],
        goal: { catch: 3, maxFalse: 0 },
        deploys: 3,
        lesson: "A count alone cannot tell a spray from a phone with an old password: both send many failures. The unique count of accounts is what separates them, and the count still filters out the small scripts.",
      },
      {
        kind: "queue",
        title: "Work the Alerts Page",
        hints: [
          "Open each alert and read the rule, the reason and the entities before choosing an action.",
          "Check the documents behind the alert against what the rule intends to catch, and weigh the context given for each.",
        ],
        teaches: "Working Elastic Security alerts one by one: reading the fields and context, then taking the action an analyst would. It practices the reading's 'reading an alert' and 'triage, step by step' sections. Tier 1 analysts do this on every shift.",
        primer: {
          title: "Read, Check, Decide",
          points: [
            "Start with the rule name and kibana.alert.reason, then the entities: user, host, source.",
            "Open the documents behind the alert and check them against the rule's intent.",
            "Decide from the evidence, and record why in the alert's notes.",
          ],
        },
        prompt: "Three open alerts from the teaching wing. Open each one, read the fields and the context, and take the action Mira would.",
        console: "Security · Alerts · workflow status: open",
        actions: [
          { id: "close", label: "Close: benign or false positive", tone: "close" },
          { id: "case", label: "Add to case and escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "a1", time: "15 Nov 09:12", severity: "Medium", rule: "Brightwater - RDP by service account", entity: "svc_patch on bw-lab-05",
            fields: [
              { k: "kibana.alert.rule.type", v: "query" },
              { k: "user.name", v: "svc_patch" },
              { k: "source.ip", v: "10.30.5.10" },
              { k: "host.name", v: "bw-lab-05" },
              { k: "winlog.logon.type", v: "RemoteInteractive" },
            ],
            context: "10.30.5.10 is the IT jump host. Runbook RB-112 has svc_patch log on over RDP to lab servers during the Sunday patch window, 09:00 to 11:00 UTC.",
            answer: "close",
            why: "The jump host, the patch account and the patch window all agree with an approved runbook. Close it and ask for a documented exception for svc_patch from 10.30.5.10 so the rule stays quiet for this case only.",
            verify: { result: "confirmed", message: "IT: patch run for the lab servers started at 09:05 on Sunday 15 Nov from the jump host under RB-112." },
          },
          {
            id: "a2", time: "16 Nov 10:47", severity: "High", rule: "Threat Intel IP Address Indicator Match", entity: "bw-lab-11",
            fields: [
              { k: "kibana.alert.rule.type", v: "threat_match" },
              { k: "source.ip", v: "10.30.60.71" },
              { k: "destination.ip", v: "203.0.113.45" },
              { k: "process.name", v: "rundll32.exe" },
              { k: "threat.enrichments.indicator.ip", v: "203.0.113.45" },
            ],
            context: "The indicator is a command-and-control address from the clinic group's threat feed, first seen two days ago. bw-lab-11 is a shared lab PC.",
            answer: "case",
            why: "An outbound connection from rundll32.exe to a fresh command-and-control indicator is not something to close from the queue. Add it to a case, investigate the host in Timeline and escalate.",
          },
          {
            id: "a3", time: "16 Nov 11:30", severity: "Low", rule: "First RDP logon to host in 14 days", entity: "a.nowak on bw-lab-08",
            fields: [
              { k: "kibana.alert.rule.type", v: "new_terms" },
              { k: "user.name", v: "a.nowak" },
              { k: "source.ip", v: "10.30.5.10" },
              { k: "host.name", v: "bw-lab-08" },
            ],
            context: "a.nowak joined the helpdesk on 9 November. Ticket HD-5521 asks the helpdesk to fix the projector driver on bw-lab-08 today.",
            answer: "close",
            why: "A new terms rule fires on anything new, and a new helpdesk member's first visit to a host is new by definition. The ticket and the jump host explain it.",
            verify: { result: "confirmed", message: "Helpdesk lead: a.nowak is working HD-5521 on bw-lab-08 this morning." },
          },
        ],
      },
    ],
    "es-r8": [
      {
        kind: "queue",
        title: "Triage the Five Failing Hosts",
        teaches: "Judging each host from its own evidence after a hunt: how many accounts it failed against, whether a guess then succeeded, and what the owner can prove. It practices the reading's hunt steps from hypothesis to pivot. Analysts work hunt results this way, host by host, before naming a foothold.",
        hints: [
          "For each host read three columns first: failures sent, distinct accounts, and whether a success followed the failures.",
          "One account means a stale password, not a spray. Many accounts followed by a success is the dangerous shape. An owner's statement counts only once Verify with IT backs it."
        ],
        primer: {
          title: "Name the Foothold From Its Own Records",
          points: [
            "Many different accounts from one source is the shape of a spray; one account repeated is a stale password or a typo.",
            "A success after the failures means a guess worked, and that account is now in the attacker's hands.",
            "An owner's explanation is context: confirm it with IT before closing on it.",
            "The next pivot is always the account that succeeded: where did it log on next?"
          ]
        },
        prompt: "The hunt over the teaching wing found five hosts sending failed logons on 15 November. Open each one, read its numbers and context, verify with IT where an owner's claim matters, and decide.",
        console: "Elastic Security · Hunt results · teaching wing",
        actions: [
          { id: "close", label: "Explained: close with the reason", tone: "close" },
          { id: "escalate", label: "Likely foothold: escalate and pivot", tone: "escalate" }
        ],
        alerts: [
          { id: "s1", time: "15 Nov", severity: "Low", rule: "Failed logon source", entity: "k.osei's phone (10.30.60.21)",
            fields: [{ k: "failures sent", v: "44" }, { k: "distinct user.name", v: "1 (k.osei)" }, { k: "success after failures", v: "yes, k.osei" }],
            context: "k.osei says their phone mail client kept an old password after a reset.", answer: "close", why: "44 failures against one account, then that same user signing in: a device with a stale password, not a spray." },
          { id: "s2", time: "15 Nov", severity: "High", rule: "Failed logon source", entity: "bw-lab-40 (10.30.62.40)",
            fields: [{ k: "failures sent", v: "27" }, { k: "distinct user.name", v: "19" }, { k: "success after failures", v: "yes, svc_print" }],
            context: "The room's booking system shows nobody was in the lab at the time.", answer: "escalate", why: "19 different accounts from one host, then a success as a service account, with nobody in the room. That is a spray that worked. Escalate, have svc_print disabled or reset and its sessions ended, and pivot to where svc_print logged on next." },
          { id: "s3", time: "15 Nov", severity: "Medium", rule: "Failed logon source", entity: "bw-lab-55 (10.30.60.55)",
            fields: [{ k: "failures sent", v: "11" }, { k: "distinct user.name", v: "11" }, { k: "success after failures", v: "no" }],
            context: "The exam office says its new exam software ran a login test with dummy accounts.", answer: "close", why: "Spray-shaped, but nothing succeeded and IT confirmed the exam software's login test with a ticket. Close it with the ticket number; if it recurs without a ticket, it becomes a lead.",
            verify: { result: "confirmed", message: "Exam office change CHG-8812: login test of the new exam software on bw-lab-55, 15 Nov 09:00 to 10:00, using test accounts exam01 to exam11." } },
          { id: "s4", time: "15 Nov", severity: "Medium", rule: "Failed logon source", entity: "bw-jump (10.30.5.10)",
            fields: [{ k: "failures sent", v: "6" }, { k: "distinct user.name", v: "3" }, { k: "success after failures", v: "yes, adm_tmalik" }],
            context: "IT admin T. Malik says they mistyped while switching between three admin accounts.", answer: "close", why: "A few failures across the admin's own three accounts, then a success, explained and confirmed by IT's change record for that maintenance.",
            verify: { result: "confirmed", message: "IT change CHG-8790: T. Malik maintenance on bw-jump, 15 Nov 07:30 to 08:30, using adm_tmalik, adm_tmalik2 and adm_tmalik_sql." } },
          { id: "s5", time: "15 Nov", severity: "Low", rule: "Failed logon source", entity: "bw-lab-scan01 (10.30.70.16)",
            fields: [{ k: "failures sent", v: "58" }, { k: "distinct user.name", v: "1 (svc_nessus_lab)" }, { k: "success after failures", v: "no" }],
            context: "The vulnerability team says the scanner's credential expired on Monday.", answer: "close", why: "58 failures against the scanner's own account and no success: an expired credential. Close it and ask the vulnerability team to fix the stored password." }
        ]
      },
    ],
  },
};

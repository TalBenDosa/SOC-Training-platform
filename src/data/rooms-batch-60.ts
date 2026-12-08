/**
 * Learning Rooms -- Batch 60
 *
 * Rooms in this batch:
 *  1. elastic-stack-investigation -- Elastic Stack Investigation: Discover, KQL, EQL and Detections
 *
 * Gap closed: the platform taught Microsoft Kusto KQL, Splunk SPL and Sentinel, but never the
 * Elastic Stack: its ingest architecture, ECS, Discover, Kibana Query Language (which is not
 * Kusto), Lucene, EQL, ES|QL, Lens dashboards, Elastic Security rules, alert triage and Timeline.
 *
 * SOURCES consulted (Elastic and Microsoft documentation, checked 2026-11-23):
 *  - Winlogbeat security module ingest pipeline (security_standard.yml): event.action values
 *    (4624 logged-in, 4625 logon-failed, 4720 added-user-account, 4725 disabled-user-account,
 *    4728/4732 added-member-to-group, 4733 removed-member-from-group, 4740 locked-out-user-account),
 *    event.category/type per code, the logon type table (3 Network, 10 RemoteInteractive),
 *    winlog.logon.failure.reason/status/sub_status, %%2310 "Account currently disabled.",
 *    0xC0000072 "User logon to account disabled by administrator", group.name from TargetUserName.
 *  - Elastic Agent, Fleet, integrations and data stream naming (type-dataset-namespace),
 *    backing indices (.ds-...), ILM phases, ingest pipelines and _simulate.
 *  - Logstash beats input (5044), filter plugins (grok, dissect, mutate, date), elasticsearch output.
 *  - ECS field reference: event.kind/category/type/outcome allowed values, user.*, source.*,
 *    group.*, related.*, host.*.
 *  - Kibana Discover, data views, filters (pin across all apps; pinned filters are not saved with
 *    the dashboard, visualization or Discover session), field statistics.
 *  - Kibana Query Language reference (field:value, quoted phrases, and/or/not, value lists,
 *    wildcards, ranges, exists with field:*, nested field syntax, escaping) and Lucene query
 *    syntax (AND/OR/NOT, _exists_, [a TO b], regex, fuzzy).
 *  - EQL syntax (event category where, ==, :, sequence by, with maxspan, with runs 1-100, until,
 *    missing events, sample) and ES|QL (FROM, WHERE, STATS ... BY, COUNT_DISTINCT, SORT, LIMIT,
 *    BUCKET, KEEP, EVAL).
 *  - Kibana Lens (date histogram, top values, unique count is approximate, formulas, reference lines),
 *    dashboards and controls.
 *  - Elastic Security detection rule types (custom query, machine learning, threshold, EQL,
 *    indicator match, new terms, ES|QL), schedule and look-back, exceptions, alert suppression,
 *    alert workflow status (open, acknowledged, closed), kibana.alert.* fields, Timeline, cases.
 *  - Microsoft event documentation for 4624, 4625 (status/substatus), 4720, 4732, 4733, 4768.
 *
 * LOG RULES: raw blocks are Elastic documents as Discover's JSON view shows them (ECS plus the
 * winlog.* fields the Windows/System integration keeps), vendor "Windows Security". No verdict
 * fields. Documentation-range and 10.x addresses only. Brightwater Clinics is fictional.
 */

const L = (...lines: string[]) => lines.join("\n");

export const roomsBatch60 = [
  {
    "id": "elastic-stack-investigation",
    "title": "Elastic Stack Investigation: Discover, KQL, EQL and Detections",
    "description": "Investigate inside the Elastic Stack: follow Windows events from Elastic Agent to a data stream, read ECS documents, filter in Discover, write Kibana Query Language (which is not Kusto), EQL sequences and ES|QL, build Lens views for four classic Windows detections, triage Elastic Security alerts and run a hunt from hypothesis to report.",
    "difficulty": "intermediate",
    "category": "SIEM",
    "estimatedMinutes": 110,
    "xp": 315,
    "icon": "🔎",
    "prerequisites": [
      "siem-fundamentals",
      "windows-event-logs"
    ],
    "tasks": [
      {
        "type": "reading",
        "id": "es-r1",
        "heading": "The Elastic Stack: From Event Log to Data Stream",
        "content": L(
          "**What this is.** The Elastic Stack is a set of products that collect, store, search and visualize data: Elasticsearch stores and searches it, Kibana is the web interface, and Beats, Elastic Agent and Logstash bring the data in. Elastic Security is the SIEM (security information and event management) app inside Kibana.",
          "**What you will be able to do.** Name each component a Windows event passes through, say where it was parsed, and find the data stream (the named store) that holds it.",
          "",
          "### The components",
          "",
          "| Component | Job | Analyst's question |",
          "|---|---|---|",
          "| Elasticsearch | The database: stores JSON documents in indices and answers queries | Which index or data stream holds my data? |",
          "| Kibana | The interface: Discover, Lens, dashboards, Elastic Security, Timeline | Which app am I in, and which data view? |",
          "| Beats | Single-purpose shippers: Winlogbeat (Windows event logs), Filebeat (log files), Packetbeat (network), Auditbeat (Linux audit, file integrity) | Which Beat and which module produced the fields? |",
          "| Elastic Agent | One agent that replaces several Beats; it runs integrations (the System and Windows integrations read Windows event logs) | Which agent policy and integration is on this host? |",
          "| Fleet and Fleet Server | Central management of Elastic Agents from Kibana: enroll, assign an agent policy, upgrade | Is the agent healthy, and is the integration enabled? |",
          "| Logstash | Optional pipeline server: input, filter, output, for parsing or routing before Elasticsearch | Did a filter change the event on the way? |",
          "| Ingest pipeline | Processors that run inside Elasticsearch before a document is stored | Which pipeline parsed this, and did it fail? |",
          "",
          "An analogy: Beats and Agent are the couriers that collect parcels at each building, Logstash is an optional sorting depot, the ingest pipeline is the label printer at the warehouse door, Elasticsearch is the warehouse, and Kibana is the catalog you search.",
          "",
          "### Logstash in one screen",
          "",
          "Logstash reads from inputs, transforms with filters and writes to outputs. Beats talk to it on TCP port 5044 by default.",
          "",
          "```",
          "input  { beats { port => 5044 } }",
          "filter {",
          "  dissect { mapping => { \"message\" => \"%{ts} %{+ts} %{+ts} %{host} %{msg}\" } }",
          "  date    { match => [ \"ts\", \"MMM dd HH:mm:ss\" ] }",
          "}",
          "output { elasticsearch { hosts => [\"https://es01:9200\"] data_stream => \"true\" } }",
          "```",
          "",
          "### Ingest pipelines",
          "",
          "An ingest pipeline is a list of processors that Elasticsearch runs on each document: grok and dissect (split text into fields), set, rename and remove (shape fields), date (parse a timestamp into @timestamp), geoip (add source.geo.* from an IP), user_agent (split a browser string), script (Painless code) and pipeline (call another pipeline). An on_failure block decides what happens when a processor fails; the Elastic integrations record the error in error.message instead of dropping the event. You test a pipeline without indexing anything with POST _ingest/pipeline/<name>/_simulate.",
          "",
          "### Indices, data streams and retention",
          "",
          "An index is a collection of documents with a mapping (each field's type: keyword, text, long, ip, date). Elastic Agent writes to data streams named type-dataset-namespace. The Security log collected by the System integration in the default namespace lands in logs-system.security-default. Sysmon from the Windows integration lands in logs-windows.sysmon_operational-default. Winlogbeat on its own writes to a winlogbeat-<version> data stream.",
          "",
          "A data stream is append-only and every document needs @timestamp. Behind it sit hidden backing indices such as .ds-logs-system.security-default-2026.11.18-000004. Index lifecycle management (ILM) rolls over to a new backing index by size or age and moves old ones through the hot, warm, cold, frozen and delete phases. The delete phase decides how far back an investigation can ever look.",
          "",
          "```",
          "GET _data_stream/logs-system.security-default",
          "",
          "\"name\": \"logs-system.security-default\",",
          "\"indices\": [ { \"index_name\": \".ds-logs-system.security-default-2026.11.11-000003\" },",
          "             { \"index_name\": \".ds-logs-system.security-default-2026.11.18-000004\" } ],",
          "\"ilm_policy\": \"logs\"",
          "```",
          "",
          "### What an analyst asks",
          "",
          "- Which integration or Beat collected this, and is it still sending? An agent marked Unhealthy in Fleet means a gap, not a quiet host.",
          "- Which data stream holds it, and does my data view's pattern (for example `logs-*`) include it?",
          "- Did an ingest pipeline fail? Search error.message : * for documents that were stored half-parsed.",
          "- How long does ILM keep it? A hunt for last quarter is pointless if the delete phase is 30 days."
        ),
        "diagram": "flowchart LR\n  A[Windows Security log] --> B[Elastic Agent: System integration]\n  F[Fleet in Kibana] -. agent policy .-> B\n  B --> C[Ingest pipeline: parse to ECS]\n  W[Winlogbeat] --> G[Logstash, optional]\n  G --> C\n  C --> D[Data stream logs-system.security-default]\n  D --> E[Backing indices under ILM]\n  D --> K[Kibana: Discover, Lens, Security]",
        "diagramCaption": "Two roads into Elasticsearch for one Windows event",
        "image": {
          "src": "/lesson-images/elastic/elastic-data-flow.svg",
          "alt": "Data flow diagram: a Windows host runs Elastic Agent with the System integration, managed by Fleet; a second host runs Winlogbeat through an optional Logstash; both reach an ingest pipeline that writes ECS fields into the data stream logs-system.security-default, whose backing indices age through hot, warm, cold and delete phases, and Kibana reads the data stream.",
          "caption": "Collection, parsing and storage are three separate places where an event can be lost or changed.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "Elastic Agent's System integration collects the Security log in the default namespace. Where do the documents land?",
          "options": [
            "In the data stream logs-system.security-default, stored in hidden .ds- backing indices",
            "In an index named winlogbeat-security, created once per day by the Windows integration",
            "In the Fleet Server's own index, until Kibana copies them into a data view at query time",
            "In the Logstash queue, because every Elastic Agent event must pass through Logstash first"
          ],
          "answer": 0,
          "explanation": "Agent data streams are named type-dataset-namespace, so the Security log from the System integration in the default namespace is logs-system.security-default, backed by hidden .ds- indices that ILM rolls over. winlogbeat-<version> is what standalone Winlogbeat writes. Fleet Server manages agents and does not store their events. Logstash is optional; Agent can write straight to Elasticsearch."
        }
      },
      {
        "type": "question",
        "id": "es-q1",
        "question": "Brightwater's analysts see Security events from 40 servers in Discover, but nothing from bw-pacs-02 since 23:10 yesterday. The data view is logs-*, and bw-pacs-02 runs Elastic Agent with the System integration. What should you check first?",
        "options": [
          "The agent's status in Fleet, because a stopped or unhealthy agent leaves a gap that looks like a quiet host",
          "The Lucene setting in the query bar, because Discover hides hosts whose names contain a hyphen",
          "The ILM delete phase, because a delete phase removes the newest documents of a host first",
          "The dashboard's pinned filters, because a pin made in another app is saved inside the data view"
        ],
        "answer": 0,
        "explanation": "One host going silent while the others keep arriving points at collection: check the agent in Fleet (status, last check-in, policy, integration errors). The query language has nothing to do with hyphens in host names. ILM deletes the oldest backing indices, never the newest documents of one host. Pinned filters are not saved inside a data view; a stray filter would also hide history, not stop at a timestamp for one host only.",
        "xp": 10
      },
      {
        "type": "reading",
        "id": "es-r2",
        "heading": "ECS: One Name for Every Field",
        "content": L(
          "**What this is.** The Elastic Common Schema (ECS) is a published list of field names and types that every Elastic integration maps its data into: the logged-on account is user.name whether it came from Windows, Linux or a VPN. Fields that ECS does not cover keep a source prefix, such as winlog.event_data.* for Windows.",
          "**What you will be able to do.** Read a Windows Security document in Kibana, know which field answers which question, and know when to fall back from ECS to the original winlog field.",
          "",
          "### The ECS fields you will use every day",
          "",
          "| Field | Meaning | Example values |",
          "|---|---|---|",
          "| @timestamp | When the event happened (UTC in storage, shown in your browser's time zone) | 2026-11-18T01:55:19.402Z |",
          "| event.code | The source's own event ID, stored as a keyword (text) | \"4625\" |",
          "| event.action | A readable action name set by the pipeline | logon-failed, logged-in, added-member-to-group |",
          "| event.category | ECS category, an array | authentication, iam, process, network |",
          "| event.type | ECS sub-type, an array | start, end, change, creation, group, user |",
          "| event.outcome | success, failure or unknown | failure |",
          "| event.kind | event for raw events, alert for detection alerts | event |",
          "| host.name | The host that wrote the event | bw-fs-01 |",
          "| user.name, user.domain | The account the event is about | a.feld, BRIGHTWATER |",
          "| source.ip, source.port | Where a network logon came from | 10.30.40.77 |",
          "| group.name | The group in a membership change | Administrators |",
          "",
          "### The winlog fields that stay",
          "",
          "The Windows data keeps its own structure under winlog: winlog.channel (Security), winlog.provider_name (Microsoft-Windows-Security-Auditing), winlog.computer_name, winlog.record_id, and every field of the event's EventData under winlog.event_data, with the names Windows uses: TargetUserName, SubjectUserName, LogonType, IpAddress, Status, SubStatus, MemberSid, MemberName. The pipeline also adds readable versions: winlog.logon.type (Network, RemoteInteractive) and winlog.logon.failure.reason, status and sub_status as text. On a 4624, winlog.logon.id is the new session's logon ID (TargetLogonId); every later event that session causes carries the same value as SubjectLogonId, which is how you tie an action to a logon.",
          "",
          "### Four events, mapped",
          "",
          "| Event | Meaning | The fields that answer the questions |",
          "|---|---|---|",
          "| 4625 | An account failed to log on | user.name (who was tried), source.ip, winlog.event_data.LogonType, Status and SubStatus (why) |",
          "| 4624 | An account logged on | user.name, source.ip, winlog.event_data.LogonType (3 network, 10 Remote Desktop), winlog.logon.id |",
          "| 4720 | A user account was created | winlog.event_data.TargetUserName, copied to user.target.name (the new account); SubjectUserName, copied to user.name (who created it) |",
          "| 4732 | A member was added to a security-enabled local group | group.name (from TargetUserName), MemberSid and MemberName (who was added), SubjectUserName (who did it) |",
          "",
          "Related codes: 4733 removes a member from a local group, 4728 and 4729 do the same for global groups, 4756 and 4757 for universal groups, and 4725 disables an account.",
          "",
          "### Why a failure happened: Status and SubStatus",
          "",
          "| SubStatus (or Status) | Meaning |",
          "|---|---|",
          "| 0xc000006a | Correct user name, wrong password |",
          "| 0xc0000064 | The user name does not exist |",
          "| 0xc0000072 | The account is disabled (FailureReason %%2310, Account currently disabled.) |",
          "| 0xc0000234 | The account is locked out |",
          "| 0xc0000071 | The password has expired |",
          "",
          "A typical disabled-account failure carries Status 0xc000006e and SubStatus 0xc0000072, so always read SubStatus. Logons against a disabled account are a classic detection: the person who owned it has usually left, so someone is trying a stored or guessed credential.",
          "",
          "### Pitfalls",
          "",
          "- event.code is a keyword, so event.code > 4700 compares text, not numbers. Use exact values or a value list.",
          "- On 4624 and 4625, user.name is the target account. On 4720 and 4732 the pipeline puts SubjectUserName, the account that made the change, into user.name, and on 4732 the member added is MemberSid. A local account added to a local group often shows MemberName as -, so the SID is the only name you get.",
          "- If an ECS field is missing, open the JSON view: the original value is usually still under winlog.event_data."
        ),
        "codeExample": L(
          "{",
          "  \"@timestamp\": \"2026-11-16T09:41:07.118Z\",",
          "  \"event.code\": \"4624\",",
          "  \"event.action\": \"logged-in\",",
          "  \"event.category\": [\"authentication\"],",
          "  \"event.outcome\": \"success\",",
          "  \"host.name\": \"bw-print-01\",",
          "  \"user.name\": \"svc_scan2mail\",",
          "  \"source.ip\": \"10.30.70.31\",",
          "  \"winlog.event_data.LogonType\": \"3\",",
          "  \"winlog.logon.type\": \"Network\"",
          "}"
        ),
        "image": {
          "src": "/lesson-images/elastic/ecs-field-mapping.svg",
          "alt": "Mapping diagram: on the left the EventData of a Windows 4625 event (TargetUserName, IpAddress, LogonType, Status, SubStatus, FailureReason); arrows lead through the ingest pipeline to the right, where the same values appear as ECS fields (user.name, source.ip, event.code, event.outcome) and as winlog.event_data and winlog.logon.failure fields that keep the Windows names.",
          "caption": "ECS gives one name per idea; the winlog fields keep everything Windows said.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "A 4625 shows Status 0xc000006e and SubStatus 0xc0000072. What happened?",
          "options": [
            "Someone tried to log on with an account that is disabled",
            "Someone typed the right user name with the wrong password",
            "Someone tried a user name that does not exist in the domain",
            "Someone's account was locked out after too many failures"
          ],
          "answer": 0,
          "explanation": "0xc0000072 is the disabled-account code, and Windows writes it in SubStatus while Status carries the general 0xc000006e. A wrong password is 0xc000006a, an unknown user name is 0xc0000064 and a locked-out account is 0xc0000234."
        }
      },
      {
        "type": "log_analysis",
        "id": "es-la1",
        "heading": "Read the Document: A Failure on bw-fs-01",
        "context": "Brightwater Clinics, night of 18 November. Mira expanded one document in Discover (data view logs-*, JSON view). It is one of 34 failed network logons against the file server bw-fs-01 between 01:52 and 01:58 UTC. a.feld was a radiology contractor whose contract ended in October. bw-ws-0412 (10.30.40.77) is a radiology workstation normally used by r.haddad.",
        "event": {
          "id": "evt-es-la1-001",
          "ts": "2026-11-18T01:55:19.402Z",
          "source": "windows_security",
          "vendor": "Windows Security",
          "event_type": "auth_failure",
          "severity": "medium",
          "hostname": "bw-fs-01",
          "src_ip": "10.30.40.77",
          "description": "Windows Security event 4625 on bw-fs-01, collected by Elastic Agent (System integration).",
          "mitre_technique": "T1110.003",
          "raw": {
            "@timestamp": "2026-11-18T01:55:19.402Z",
            "event.code": "4625",
            "event.action": "logon-failed",
            "event.category": ["authentication"],
            "event.type": ["start"],
            "event.outcome": "failure",
            "event.provider": "Microsoft-Windows-Security-Auditing",
            "event.dataset": "system.security",
            "host.name": "bw-fs-01",
            "user.name": "a.feld",
            "user.domain": "BRIGHTWATER",
            "source.ip": "10.30.40.77",
            "source.port": 51744,
            "winlog.channel": "Security",
            "winlog.computer_name": "bw-fs-01.brightwater.example",
            "winlog.record_id": "8812604",
            "winlog.event_data.TargetUserName": "a.feld",
            "winlog.event_data.TargetDomainName": "BRIGHTWATER",
            "winlog.event_data.LogonType": "3",
            "winlog.event_data.AuthenticationPackageName": "NTLM",
            "winlog.event_data.WorkstationName": "BW-WS-0412",
            "winlog.event_data.IpAddress": "10.30.40.77",
            "winlog.event_data.Status": "0xc000006e",
            "winlog.event_data.SubStatus": "0xc0000072",
            "winlog.event_data.FailureReason": "%%2310",
            "winlog.logon.type": "Network",
            "winlog.logon.failure.reason": "Account currently disabled.",
            "winlog.logon.failure.status": "Unknown user name or bad password.",
            "winlog.logon.failure.sub_status": "User logon to account disabled by administrator"
          }
        },
        "questions": [
          {
            "question": "Which fields tell you why this logon failed?",
            "options": [
              "winlog.event_data.SubStatus 0xc0000072 and winlog.logon.failure.reason: the account is disabled",
              "event.outcome failure and event.action logon-failed: they state the reason for the failure",
              "winlog.event_data.AuthenticationPackageName NTLM: NTLM logons always fail on a file server",
              "winlog.event_data.LogonType 3: a network logon is refused when the user is not at the console"
            ],
            "answer": 0,
            "explanation": "SubStatus 0xc0000072 and the pipeline's readable winlog.logon.failure.reason both say the account is disabled. event.outcome and event.action only say that it failed, not why. NTLM is an ordinary authentication package for a network logon to a file server, and logon type 3 is how every file share access arrives.",
            "xp": 10
          },
          {
            "question": "Where did the attempt come from, and how do you know?",
            "options": [
              "From bw-ws-0412 at 10.30.40.77: source.ip and the WorkstationName in event_data agree",
              "From bw-fs-01 itself: host.name names the machine that started the logon attempt",
              "From a.feld's own laptop: user.name always names the device that sent the request",
              "From the domain controller: NTLM failures are written by the DC on behalf of clients"
            ],
            "answer": 0,
            "explanation": "source.ip (copied from IpAddress) is 10.30.40.77 and WorkstationName is BW-WS-0412, the radiology workstation. host.name is the server that wrote the event, the target. user.name is the account that was tried, not a device. This 4625 was written by bw-fs-01, the server that received the NTLM attempt.",
            "xp": 10
          },
          {
            "question": "What is the most useful next query in Discover?",
            "options": [
              "event.code : \"4625\" and source.ip : \"10.30.40.77\", then look at how many different user.name values it tried",
              "user.name : \"a.feld\" over the last hour only, because a disabled account cannot be used anywhere else",
              "host.name : \"bw-fs-01\" with no other filter, to read every event the server wrote overnight",
              "event.outcome : \"success\" across all hosts, because failures are noise once an account is disabled"
            ],
            "answer": 0,
            "explanation": "The pivot is the source: one workstation failing against a contractor account that was disabled when the contract ended is a lead, and counting the distinct accounts it tried tells you whether this is one stale credential or a spray. Limiting to a.feld for an hour misses the other 33 failures. Reading every event from bw-fs-01 drowns the signal. Successes across all hosts without the source filter have no link to this lead; the useful success search is the one for 10.30.40.77.",
            "xp": 15
          }
        ]
      },
      {
        "type": "reading",
        "id": "es-r3",
        "heading": "Discover: Data Views, Time, Fields and Filters",
        "content": L(
          "**What this is.** Discover is Kibana's app for searching and reading individual documents. Everything you see there is decided by four controls: the data view, the time picker, the query bar and the filter pills.",
          "**What you will be able to do.** Point Discover at the right data, narrow it with the time picker, query and filters, read a document, and know which filters follow you into other apps.",
          "",
          "### Data views",
          "",
          "A data view (called an index pattern before Kibana 8) tells Kibana which indices or data streams to read and which field is the time field. You create one in Stack Management, Data Views, with a pattern such as `logs-*` or `logs-system.security-*`. A pattern that is too narrow hides data; one that is too wide (`*`) is slow and mixes unrelated mappings. Elastic Security uses its own list of index patterns, set in its advanced settings.",
          "",
          "### The time picker",
          "",
          "Every Discover search is bounded by the time picker. Quick select offers relative ranges (Last 15 minutes, Last 7 days), and you can type relative values such as now-24h or absolute dates. Times show in the browser's time zone unless the dateFormat:tz advanced setting says otherwise, while @timestamp is stored in UTC. When a colleague says 02:14, ask which zone.",
          "",
          "### The field list and the document",
          "",
          "The sidebar lists the fields present in the loaded documents. Clicking a field shows its top values computed from a sample of the documents loaded, not from the whole index, so treat the percentages as a hint. From there you can add the field as a column, filter for a value (+) or filter it out (-), or open Visualize to build a Lens chart. Expanding a document shows a table view and a JSON view. The JSON view shows exactly what is stored, which is where you check a field's real name and type.",
          "",
          "### Filters",
          "",
          "Filters are the pills under the query bar. Add filter offers the operators is, is not, is one of, is not one of, exists, does not exist, is between and is not between. Each pill can be edited, negated (Exclude results), temporarily disabled, or edited as Query DSL (the JSON query Elasticsearch runs). Filters and the query bar text are combined with AND.",
          "",
          "| Filter state | What it does | Saved with a Discover session or dashboard? |",
          "|---|---|---|",
          "| Regular (app) filter | Applies only in the current app | Yes, when you save the object |",
          "| Pinned filter (Pin across all apps) | Follows you into Discover, Lens, dashboards and Maps | No, pins live in the URL and the session |",
          "| Disabled filter | Kept on the bar but not applied | Saved in its disabled state |",
          "| Negated filter | Excludes matching documents (shown as NOT) | Yes |",
          "",
          "Analogy: a regular filter is a note on one page of your notebook; a pinned filter is a pair of tinted glasses you keep wearing as you walk from room to room. The glasses are handy when every view should be about one host, and dangerous when you forget you are wearing them.",
          "",
          "### Saving and sharing",
          "",
          "Save a search as a Discover session (older Kibana called it a saved search) to reopen it or add it to a dashboard. Share copies a link that carries the query, filters and time. Inspect shows the request Kibana sent and the hit count, which settles arguments about what a query really asked.",
          "",
          "### What an analyst asks",
          "",
          "- Which data view am I on, and does it include the data stream I need?",
          "- Is the time range wide enough, and in which zone am I reading it?",
          "- Is there a pinned or disabled filter I forgot about? A pin from an earlier case can silently hide the next one."
        ),
        "image": {
          "src": "/lesson-images/elastic/discover-anatomy.svg",
          "alt": "Annotated mock-up of the Discover screen: the data view selector at top left, the query bar with a KQL language badge, the time picker at top right, a row of filter pills where one pinned pill is marked with a pin and one disabled pill is struck through, the field list on the left with a top values popover, a histogram of hits over time, and the document table with one expanded document.",
          "caption": "Four controls decide what Discover shows: data view, time, query and filters.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "You pin the filter host.name : bw-lab-07 in Discover, open a dashboard and then save the dashboard. What happens to the pin?",
          "options": [
            "It filters the dashboard while you work, but it is not saved with the dashboard",
            "It is saved into the dashboard and applies to everyone who opens it later on",
            "It is dropped as soon as you leave Discover, because pins work in one app only",
            "It is written into the data view, so every app that uses logs-* is filtered"
          ],
          "answer": 0,
          "explanation": "A pinned filter follows you across apps and filters what you see, but it lives in the URL and session and is not saved with the dashboard, visualization or Discover session. Only a regular filter is saved with the object. Pins do not stay in one app, and filters are never written into a data view."
        }
      },
      {
        "type": "question",
        "id": "es-q2",
        "question": "Yesterday Mira pinned host.name : \"bw-fs-01\" for a case. Today she opens the overnight dashboard from a link in the same browser session and sees failed logons only from bw-fs-01, although she expects 40 servers. The dashboard owner sees all 40. What explains it?",
        "options": [
          "Her pinned filter still applies in this session and narrows every app she opens",
          "The owner saved a host filter inside the dashboard that only Mira's account can see",
          "Discover changed the data view to logs-system.security-* when the dashboard opened",
          "The time picker in her session always resets to the last 15 minutes on a dashboard"
        ],
        "answer": 0,
        "explanation": "Pinned filters follow you across apps in your session, so her old pin narrows the dashboard for her and not for the owner. A filter saved in a dashboard applies to everyone who opens it. Opening a dashboard does not swap Discover's data view, and a narrower time range would reduce events from every server, not leave exactly one host. Check the filter bar for a pin before trusting an empty or narrow view.",
        "xp": 10
      },
      {
        "type": "reading",
        "id": "es-r4",
        "heading": "Kibana Query Language and Lucene in the Query Bar",
        "content": L(
          "**What this is.** Kibana Query Language (KQL) is the default language of Kibana's query bar: a filtering language that returns matching documents. It shares its initials with Microsoft's Kusto Query Language and nothing else. Kibana KQL has no pipes, no tables and no aggregation. Lucene is the older alternative syntax you can switch to in the same bar.",
          "**What you will be able to do.** Write KQL with field values, phrases, booleans, value lists, wildcards, ranges, exists checks and nested fields, avoid its traps, and translate a query to Lucene.",
          "",
          "### The basic form",
          "",
          "```",
          "event.code : \"4625\"",
          "event.code : \"4625\" and winlog.logon.type : \"Network\"",
          "event.code : (\"4624\" or \"4625\")",
          "not event.outcome : \"success\"",
          "(event.code : \"4625\" or event.code : \"4771\") and source.ip : 10.30.40.77",
          "```",
          "",
          "- The colon means matches. The operators and, or and not are case-insensitive, and and binds tighter than or, so use parentheses whenever you mix them.",
          "- A value list in parentheses means any of these values.",
          "- Quoted values match exactly as a phrase. Unquoted values work for single tokens.",
          "- An IP field accepts CIDR: source.ip : 10.30.40.0/24.",
          "",
          "### Wildcards",
          "",
          "`user.name : svc_*` matches svc_backup and svc_sql. A wildcard only works unquoted: `user.name : \"svc_*\"` searches for the literal text svc_* and returns nothing. A leading wildcard such as `*admin` is allowed by default (the query:allowLeadingWildcards advanced setting) but is slow on large data. Keyword fields are case-sensitive, so `user.name : SVC_*` does not match svc_backup.",
          "",
          "### Ranges",
          "",
          "```",
          "source.port >= 49152",
          "@timestamp >= \"2026-11-18T01:50:00\" and @timestamp < \"2026-11-18T02:00:00\"",
          "@timestamp < now-7d",
          "```",
          "",
          "Ranges are meant for numbers, dates and IPs. On a keyword field such as event.code the comparison is alphabetical, so event.code > 4700 is a trap.",
          "",
          "### Exists and does not exist",
          "",
          "`field : *` means the field exists in the document: `user.target.name : *` finds documents that have it, and `not user.target.name : *` finds those that do not. This is how you find events where a pipeline failed to set a field.",
          "",
          "### Nested fields and special characters",
          "",
          "Most ECS objects are plain objects, so you just write the dotted name. A field mapped with the nested type needs braces so that conditions apply to the same entry: `items:{ name : \"report.docm\" and size > 100000 }`. Escape the special characters \\ ( ) : < > \" * with a backslash, or quote the value. A Windows path in quotes needs doubled backslashes: `process.executable : \"C:\\\\Windows\\\\System32\\\\mstsc.exe\"`.",
          "",
          "### Lucene, side by side",
          "",
          "| Need | KQL | Lucene |",
          "|---|---|---|",
          "| Two conditions | event.code : 4625 and user.name : a.feld | event.code:4625 AND user.name:a.feld |",
          "| Exclude | not event.outcome : success | NOT event.outcome:success, or -event.outcome:success |",
          "| Field exists | user.name : * | _exists_:user.name |",
          "| Range | source.port >= 49152 and source.port <= 65535 | source.port:[49152 TO 65535] |",
          "| Regular expression | not supported | user.name:/svc_[a-z]+/ |",
          "| Fuzzy match | not supported | user.name:feld~1 |",
          "",
          "In Lucene the operators must be upper case; a lower case and is searched as a word. KQL adds value lists and nested-field syntax and is the language detection rules of type Custom query use by default. Choose Lucene when you need a regex or fuzzy match.",
          "",
          "### What an analyst asks",
          "",
          "- Is the field keyword (exact, case-sensitive) or text (analyzed, word by word)? The field list and the data view say which.",
          "- Did I quote a wildcard by mistake?",
          "- Are my and and or grouped the way I mean?"
        ),
        "image": {
          "src": "/lesson-images/elastic/kql-vs-lucene.svg",
          "alt": "Comparison card: the same four searches written in Kibana KQL and in Lucene, side by side, with the differences highlighted: lower case and/or/not versus upper case AND/OR/NOT, field:* versus _exists_:field, >= and <= versus [a TO b], and a regex row that only Lucene can express. A footer warns that a quoted wildcard is a literal string in KQL.",
          "caption": "Same intent, two syntaxes. Neither one is Kusto.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "Which KQL query returns documents that have no user.target.name field at all?",
          "options": [
            "not user.target.name : *",
            "user.target.name : \"\"",
            "_exists_:user.target.name",
            "user.target.name : null"
          ],
          "answer": 0,
          "explanation": "In KQL field : * means the field exists, so not field : * means it does not. An empty quoted string looks for an empty value, which is different from a missing field. _exists_ is Lucene syntax, and with no NOT it would return the opposite set. KQL has no null keyword; null would be searched as the text null."
        }
      },
      {
        "type": "query_fill",
        "id": "es-qf1",
        "heading": "Write the KQL: Vendor Accounts on the Network",
        "language": "kql",
        "context": "Brightwater's vendor support accounts all start with vnd_ and may reach servers over the network only through the vendor gateway 10.30.5.22. Mira wants every successful network logon (the kind a file share access makes) by a vendor account from anywhere else. Data view logs-*. Fill in the event code, the Windows field that carries the logon type number, the logon type number, the account pattern and the operator that excludes the gateway.",
        "template": "event.code : \"{{code}}\"\nand {{ltfield}} : \"{{lt}}\"\nand user.name : {{pattern}}\nand {{neg}} source.ip : \"10.30.5.22\"",
        "blanks": [
          {
            "id": "code",
            "answers": ["4624"],
            "placeholder": "successful logon event ID"
          },
          {
            "id": "ltfield",
            "answers": ["winlog.event_data.LogonType"],
            "placeholder": "winlog field with the logon type number"
          },
          {
            "id": "lt",
            "answers": ["3"],
            "placeholder": "network logon type number"
          },
          {
            "id": "pattern",
            "answers": ["vnd_*"],
            "placeholder": "every account starting with vnd_"
          },
          {
            "id": "neg",
            "answers": ["not"],
            "placeholder": "exclude"
          }
        ],
        "explanation": "4624 is a successful logon, and logon type 3 (Network) is how a file share or other network access arrives. The number lives in winlog.event_data.LogonType; the pipeline's text version, winlog.logon.type : \"Network\", would work just as well. The wildcard must be unquoted, because \"vnd_*\" in quotes is the literal text. not removes the vendor gateway, and and joins the lines. Read the results by source.ip and host.name: a vendor account reaching a server from an inside workstation is someone using its password away from the gateway.",
        "xp": 20
      },
      {
        "type": "question",
        "id": "es-q3",
        "question": "A colleague's saved KQL search below was meant to catch failed logons on the EHR servers, whose host names start with bw-ehr- (such as bw-ehr-app02), but it has returned nothing for weeks, although Discover shows such failures.\n\nevent.code : \"4625\" and host.name : \"bw-ehr-*\"\n\nWhat is wrong?",
        "options": [
          "The wildcard is inside quotes, so KQL searches for the literal text bw-ehr-* and finds nothing",
          "event.code is a number, so \"4625\" in quotes never matches and must be written without them",
          "KQL needs upper case AND between conditions, so the lower case and is read as a word",
          "host.name is a text field, so wildcards only work on it after switching the bar to Lucene"
        ],
        "answer": 0,
        "explanation": "In KQL a quoted value is an exact phrase, so the asterisk is a literal character; remove the quotes (host.name : bw-ehr-*). event.code is a keyword field, and \"4625\" in quotes matches it. Upper case AND is required in Lucene, while KQL operators are case-insensitive. host.name is a keyword field in ECS, and KQL wildcards work on keyword fields.",
        "xp": 15
      },
      {
        "type": "reading",
        "id": "es-r5",
        "heading": "EQL Sequences, ES|QL Pipes, and the Other KQL",
        "content": L(
          "**What this is.** Two more query languages run in Kibana. Event Query Language (EQL) finds events and ordered sequences of events. ES|QL (Elasticsearch Query Language) is a piped language that filters, computes and aggregates. Both are different from Kibana KQL and from Microsoft's Kusto KQL.",
          "**What you will be able to do.** Read and write a basic EQL query and sequence, write an ES|QL aggregation, and pick the right language for a question.",
          "",
          "### EQL: events and sequences",
          "",
          "An EQL query names an event category (the value of event.category) and a condition: process where, authentication where, network where, iam where, or any where for every category.",
          "",
          "```",
          "process where process.name == \"mstsc.exe\" and process.parent.name : \"explorer.exe\"",
          "authentication where event.code == \"4625\" and source.ip == \"10.30.60.12\"",
          "```",
          "",
          "| Operator | Meaning |",
          "|---|---|",
          "| == and != | Equal and not equal; case-sensitive; no wildcards |",
          "| : | Case-insensitive string match with wildcards: user.name : \"svc_*\" |",
          "| in, in~ | Any of a list; in~ ignores case |",
          "| like, like~, regex | Wildcard and regular-expression matches |",
          "",
          "A sequence returns events that happened in order, joined by shared values:",
          "",
          "```",
          "sequence by host.name with maxspan=15m",
          "  [iam where event.code == \"4720\"]",
          "  [iam where event.code == \"4732\" and group.name == \"Administrators\"]",
          "```",
          "",
          "- by host.name joins the steps on the same host. You can also put a by field on a single step.",
          "- with maxspan=15m means the whole sequence must fit inside 15 minutes.",
          "- [ ... ] with runs=5 repeats a step: five matching events in a row, then the next step. runs takes 1 to 100.",
          "- until [ ... ] ends a sequence early when an expiry event happens, for example a logoff.",
          "- ![ ... ] describes an event that must not happen (before, between or after the other steps), and then maxspan is mandatory.",
          "- sample by host.name returns events that share a value without caring about order.",
          "",
          "### ES|QL: pipes and statistics",
          "",
          "```",
          "FROM logs-system.security-*",
          "| WHERE event.code == \"4625\" AND @timestamp > NOW() - 1 day",
          "| STATS failures = COUNT(*), accounts = COUNT_DISTINCT(user.name) BY source.ip",
          "| WHERE accounts >= 10",
          "| SORT accounts DESC",
          "| LIMIT 20",
          "```",
          "",
          "FROM picks the data, each pipe passes a table to the next command, STATS ... BY aggregates, and EVAL, KEEP, DISSECT and GROK compute, choose and split fields. STATS COUNT(*) BY BUCKET(@timestamp, 1 hour) gives counts per hour. Without LIMIT, ES|QL returns at most 1,000 rows. COUNT_DISTINCT is approximate on very large sets, which matters only near a threshold.",
          "",
          "### Three different KQLs and friends",
          "",
          "| Question | Kibana KQL | EQL | ES\\|QL | Kusto KQL (Sentinel, Defender) |",
          "|---|---|---|---|---|",
          "| Filter documents | yes | yes | yes | yes |",
          "| Ordered sequence of events | no | yes, sequence | no | with joins and time windows |",
          "| Count, distinct count, group by | no (use Lens) | no | yes, STATS | yes, summarize |",
          "| Pipes | no | only head and tail | yes | yes |",
          "| Where it runs | Kibana query bar, custom query rules | Timeline, EQL rules, API | Discover, ES-QL rules | Microsoft products only |",
          "",
          "A Kusto query such as SecurityEvent | where EventID == 4625 | summarize dcount(TargetAccount) by IpAddress has no direct Kibana KQL form. Its Elastic equivalent is the ES|QL query above. When someone says write me a KQL, ask which one.",
          "",
          "### What an analyst asks",
          "",
          "- Do I need documents (Kibana KQL), an ordered chain (EQL) or numbers (ES|QL)?",
          "- Did I use == where the case of the value is unknown? Use : instead.",
          "- Is maxspan long enough for how fast this attack really runs?"
        ),
        "image": {
          "src": "/lesson-images/elastic/eql-sequence-timeline.svg",
          "alt": "Timeline diagram of an EQL sequence by source.ip with maxspan 10 minutes: five failed authentication events in a row marked as runs equals 5, then a successful logon from the same source, all inside a shaded 10 minute window. A second, faded row shows the same pattern stretched to 14 minutes, falling outside the window and not matching.",
          "caption": "A sequence matches only in order, on the same join key, inside maxspan.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "In EQL, which comparison matches user names regardless of capitalization and allows a wildcard?",
          "options": [
            "user.name : \"svc_*\"",
            "user.name == \"svc_*\"",
            "user.name != \"SVC_*\"",
            "user.name >= \"svc_\""
          ],
          "answer": 0,
          "explanation": "The colon operator is a case-insensitive string match that supports wildcards. == is case-sensitive and does not expand wildcards, so it would look for the literal text svc_*. != is the case-sensitive not-equal, and >= compares strings alphabetically."
        }
      },
      {
        "type": "query_fill",
        "id": "es-qf2",
        "heading": "Write the EQL: Failures, Then a Success, From One Source",
        "language": "eql",
        "context": "Mira wants a sequence that catches a spray that worked: at least five failed logons in a row from one source IP, followed by a successful logon from the same source, all within 10 minutes. 4625 and 4624 both have event.category authentication. Fill in the join field, the window, the run count and the success code.",
        "template": "sequence by {{joinkey}} with maxspan={{span}}\n  [authentication where event.code == \"4625\"] with runs={{runs}}\n  [authentication where event.code == \"{{success}}\"]",
        "blanks": [
          {
            "id": "joinkey",
            "answers": ["source.ip"],
            "placeholder": "join on the attacking address"
          },
          {
            "id": "span",
            "answers": ["10m"],
            "placeholder": "ten minutes"
          },
          {
            "id": "runs",
            "answers": ["5"],
            "placeholder": "how many failures in a row"
          },
          {
            "id": "success",
            "answers": ["4624"],
            "placeholder": "successful logon event ID"
          }
        ],
        "explanation": "sequence by source.ip joins every step on the same source address, which is what a spray has in common (the accounts differ, so joining on user.name would miss it). with maxspan=10m bounds the whole sequence, with runs=5 asks for five matching failures in a row, and the second step is the 4624 success. event.code is a keyword, so the values are quoted strings compared with ==. Expect noise from a host whose saved password is stale and then fixed; read the user.name values in the matched events before you escalate.",
        "xp": 25
      },
      {
        "type": "question",
        "id": "es-q4",
        "question": "A Sentinel analyst sends Mira this Kusto query and asks her to run it on Elastic:\n\nSecurityEvent | where EventID == 4625 | summarize Accounts = dcount(TargetAccount) by IpAddress | where Accounts >= 10\n\nWhich of these gives the same answer in Kibana?",
        "options": [
          "FROM logs-system.security-* | WHERE event.code == \"4625\" | STATS accounts = COUNT_DISTINCT(user.name) BY source.ip | WHERE accounts >= 10",
          "event.code : \"4625\" | summarize accounts = dcount(user.name) by source.ip | where accounts >= 10, typed into Discover's KQL bar",
          "sequence by source.ip [authentication where event.code == \"4625\"] with runs=10, run as an EQL query in Timeline",
          "event.code : \"4625\" and user.name : * and source.ip : *, typed into Discover's KQL bar with the Lucene switch on"
        ],
        "answer": 0,
        "explanation": "Counting distinct accounts per source is an aggregation, and ES|QL's STATS ... BY with COUNT_DISTINCT does it. Kibana KQL has no pipes or summarize, so the second query is a syntax error. The EQL sequence finds ten failures in a row from one source, which could be one account tried ten times, not ten different accounts. The last query only lists documents that have both fields; it counts nothing.",
        "xp": 15
      },
      {
        "type": "reading",
        "id": "es-r6",
        "heading": "Lens Visualizations and Dashboards for Detection",
        "content": L(
          "**What this is.** Lens is Kibana's drag-and-drop chart builder, and a dashboard is a page of Lens panels, saved Discover sessions and controls that share one time range and one filter bar. For a SOC they turn a query into a shape you can see at a glance: a spike, a new value, a ranking.",
          "**What you will be able to do.** Build the four classic Windows detection views in Lens, read them correctly, and assemble them into a dashboard.",
          "",
          "### Lens building blocks",
          "",
          "| Part | Choices that matter |",
          "|---|---|",
          "| Horizontal axis | Date histogram on @timestamp (auto interval, or fixed such as 1 hour), or Top values of a field |",
          "| Vertical axis | Count of records, Unique count of a field, Sum, Max, or a Formula |",
          "| Breakdown | Top values of a field, for example the top 5 user.name; the rest is grouped as Other |",
          "| Chart type | Bar (stacked or unstacked), line, area, metric, table, heat map |",
          "| Extras | Reference lines at a threshold, a KQL filter per layer, formulas such as count(kql='event.outcome : \"failure\"') / count() |",
          "",
          "Two reading rules. Top values are ranked and cut: a value outside the top 5 disappears into Other, so raise the size or untick Group other values when hunting a rare value. Unique count uses the cardinality aggregation, which is approximate on large sets; near a threshold, check the exact number in Discover or ES|QL.",
          "",
          "### Use case 1: failed logons per user over time",
          "",
          "```",
          "Query:      event.code : \"4625\"",
          "X axis:     @timestamp, date histogram, 1 hour",
          "Y axis:     Count of records",
          "Breakdown:  Top 5 values of user.name",
          "```",
          "",
          "One tall single-color bar is one account hammered (brute force, or a device with a stale password). Many small bars of different accounts in the same hour is the shape of a spray. Add a second panel, a table of Top values of source.ip with Unique count of user.name and Count, to tell them apart: a spray has a high unique count from one source.",
          "",
          "### Use case 2: logons by disabled accounts",
          "",
          "```",
          "Query:   event.code : \"4625\" and winlog.event_data.SubStatus : \"0xc0000072\"",
          "Table:   Top values of user.name, source.ip, host.name; Count of records",
          "Kerberos: event.code : \"4768\" and winlog.event_data.Status : \"0x12\"",
          "```",
          "",
          "Kerberos writes its failures on the domain controller as 4768 (ticket request) with Status 0x12 when the account is disabled, locked or expired, so include both. Any row here deserves a question: who still holds that account's password, and from which device?",
          "",
          "### Use case 3: service accounts logging on over Remote Desktop",
          "",
          "```",
          "Query:   event.code : \"4624\" and winlog.event_data.LogonType : \"10\" and user.name : svc_*",
          "Table:   @timestamp, user.name, source.ip, host.name",
          "Metric:  Count of records, with a reference line at 1",
          "```",
          "",
          "Service accounts run software; they do not open desktops. The 4624 type 10 is written on the host that received the session, and source.ip is where the person sat. Keep approved exceptions (a jump host) as an explicit, documented not clause, never by removing the panel.",
          "",
          "### Use case 4: local group membership changes",
          "",
          "```",
          "Query:   event.code : (\"4732\" or \"4733\") and group.name : \"Administrators\"",
          "Table:   @timestamp, host.name, winlog.event_data.SubjectUserName,",
          "         winlog.event_data.MemberSid, event.action",
          "```",
          "",
          "4732 is an add and 4733 a removal (event.action added-member-to-group or removed-member-from-group). A member added and removed again within minutes is a pattern of its own: someone used admin rights briefly and tidied up. Resolve MemberSid to a name when MemberName is -: look for the 4720 that created a local account with the same SID on that host.",
          "",
          "### From panels to a dashboard",
          "",
          "Put the four panels on one dashboard, add an options-list control for host.name and user.name, and set a default time range (Last 24 hours for a morning review). Clicking a bar or cell adds a filter for the whole dashboard; Explore in Discover opens the matching documents. Save the dashboard with its regular filters; remember pins are not saved.",
          "",
          "### What an analyst asks",
          "",
          "- Is the interval hiding a burst? A 1 day bar can flatten a 5 minute spray.",
          "- Is the value I care about hidden in Other?",
          "- Is a unique count close enough to a threshold that its approximation matters?"
        ),
        "image": {
          "src": "/lesson-images/elastic/lens-failed-logons.svg",
          "alt": "Mock Lens dashboard with four panels: a stacked bar chart of failed logons per hour broken down by user name, with one hour showing many thin colored segments; a table of source IPs with unique user count and total count; a table of disabled-account failures; and a table of local Administrators group changes listing host, subject user and member SID.",
          "caption": "Four Windows detection views on one dashboard, each answering one question.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "Your failed-logon chart breaks the bars down by Top 5 values of user.name. Where does a sixth account with only two failures appear?",
          "options": [
            "In the Other segment, unless you raise the size or untick Group other values",
            "Nowhere, because Lens drops every document that falls outside the top five",
            "As its own color, because Lens always adds every account that has failures",
            "In the Unique count, because breakdowns move small values into that metric"
          ],
          "answer": 0,
          "explanation": "Top values keeps the top N and groups the rest as Other by default. The documents are still counted, they just lose their name in the chart. Lens does not add every value as its own color, and a breakdown never moves values into a different metric."
        }
      },
      {
        "type": "flag",
        "id": "es-f1",
        "prompt": "Mira's Lens table covers 01:50 to 02:00 UTC on 18 November, query event.code : \"4625\". Mira needs the size of the spray for the incident ticket. How many different accounts did the source with the widest spread try?\n\nsource.ip | Unique count of user.name | Count of records\n10.30.22.104 | 1 | 58\n10.30.40.77 | 31 | 34\n10.30.5.10 | 3 | 7\n10.30.61.18 | 2 | 4\n10.30.18.40 | 1 | 3\n\nAnswer with a number.",
        "answer": "31",
        "hint": "Different accounts is the unique count column, not the number of failures.",
        "event": null,
        "xp": 15
      },
      {
        "type": "query_fill",
        "id": "es-qf3",
        "heading": "Write the KQL: Who Changed Local Administrators?",
        "language": "kql",
        "context": "Brightwater's endpoint management service account svc_sccm adds and removes support staff from local Administrators all day under approved change tickets. Mira wants every addition to a local Administrators group made by any other account. Fill in the event code for an add to a local group, the field that holds the group name (ECS or winlog), and the operator that removes svc_sccm.",
        "template": "event.code : \"{{code}}\"\nand {{groupfield}} : \"Administrators\"\nand {{neg}} winlog.event_data.SubjectUserName : \"svc_sccm\"",
        "blanks": [
          {
            "id": "code",
            "answers": ["4732"],
            "placeholder": "member added to a local group"
          },
          {
            "id": "groupfield",
            "answers": ["group.name", "winlog.event_data.TargetUserName"],
            "placeholder": "field with the group name"
          },
          {
            "id": "neg",
            "answers": ["not"],
            "placeholder": "exclude"
          }
        ],
        "explanation": "4732 is a member added to a security-enabled local group (4728 is the global-group version, 4733 a removal). The pipeline copies the group name from winlog.event_data.TargetUserName into group.name, so either field works. SubjectUserName is the account that made the change, and not removes the approved automation. In the results, read MemberSid: a local account added by a service account at night is the row to open first.",
        "xp": 20
      },
      {
        "type": "reading",
        "id": "es-r7",
        "heading": "Elastic Security: Detection Rules, Alerts and Timeline",
        "content": L(
          "**What this is.** Elastic Security is the SIEM app in Kibana. Its detection engine runs rules on a schedule against your data and writes each match as an alert, a document in the .alerts-security.alerts-<space> index. Analysts triage alerts on the Alerts page, investigate them in Timeline and group them into cases.",
          "**What you will be able to do.** Choose the right rule type for a detection, read a rule's schedule and an alert's key fields, and triage an alert from the flyout to Timeline to a closed status.",
          "",
          "### Rule types",
          "",
          "| Rule type | Fires when | Example |",
          "|---|---|---|",
          "| Custom query | A KQL or Lucene query matches documents | event.code : \"4624\" and winlog.event_data.LogonType : \"10\" and user.name : svc_* |",
          "| Threshold | The number of matching documents, grouped by up to a few fields, reaches a value; it can also require a minimum number of unique values of another field | 25 or more 4625 per source.ip, with at least 10 unique user.name |",
          "| Event correlation (EQL) | An EQL query or sequence matches | sequence by host.name [4720] [4732] |",
          "| Indicator match | A field in your events equals a field in a threat indicator index | source.ip matches threat.indicator.ip in logs-ti_* |",
          "| Machine learning | An anomaly detection job's anomaly score passes the rule's threshold | rare process or unusual logon time for a user |",
          "| New terms | A value (or combination) appears that was not seen in a history window | a user's first RDP logon to a host in 14 days |",
          "| ES\\|QL | The piped query returns rows | STATS ... BY source.ip with WHERE accounts >= 10 |",
          "",
          "### Schedule and look-back",
          "",
          "A rule runs every 5 minutes by default with 1 minute of additional look-back, so each run covers 6 minutes and late-arriving events are not missed. A threshold or sequence that needs a longer view (for example 30 minutes) must have a schedule and look-back that cover it. Each rule carries a severity, a risk score from 0 to 100, MITRE ATT&CK mappings and optional actions (email, Slack, webhooks).",
          "",
          "### Controlling noise",
          "",
          "- Rule exceptions stop specific documents from creating alerts (for example user.name is svc_sccm). Shared exception lists hold the same exception for many rules.",
          "- Alert suppression groups repeated alerts by a field (such as source.ip) for a time window, so one burst gives one alert with a count.",
          "- Prebuilt rules from Elastic are installed and updated from the Rules page; duplicate one before editing it.",
          "",
          "### Reading an alert",
          "",
          "```",
          "kibana.alert.rule.name        Brightwater - RDP by service account",
          "kibana.alert.rule.type        query",
          "kibana.alert.severity         high",
          "kibana.alert.risk_score       73",
          "kibana.alert.workflow_status  open",
          "kibana.alert.original_time    2026-11-16T03:02:41.551Z",
          "kibana.alert.reason           authentication event with source 10.30.61.18 by svc_report on bw-lab-03 created high alert Brightwater - RDP by service account.",
          "```",
          "",
          "The source event's own fields (user.name, source.ip, host.name) are copied into the alert, so you can filter alerts with the same KQL you use in Discover. A threshold alert also records the count and the grouped values, and an indicator match alert adds threat.enrichments with the matching indicator.",
          "",
          "### Triage, step by step",
          "",
          "1. On the Alerts page, filter by workflow status open and group by rule name, host or user to see bursts.",
          "2. Open the alert flyout: read the reason, the highlighted fields, and the Insights section (related alerts by source event, by session, by process ancestry, and prevalence of key values).",
          "3. Investigate in Timeline: Timeline opens with the alert's event and lets you add events by query (the Query tab takes KQL, the Correlation tab takes EQL, and an ES|QL tab is also available), pin events, write notes and save the investigation. Analyze event shows a process tree when process data exists.",
          "4. Verify with the owner where an action is approved work (a scanner window, a change ticket).",
          "5. Act: add the alert to a case, add a rule exception for proven benign activity, and set the workflow status to acknowledged while you work and closed when done.",
          "",
          "### What an analyst asks",
          "",
          "- Which rule type fired, and what exactly was it counting or matching?",
          "- Is this one alert or one of a suppressed burst?",
          "- Should the fix be an exception on this rule, or a change to the data or the rule itself?"
        ),
        "image": {
          "src": "/lesson-images/elastic/detection-rule-types.svg",
          "alt": "Grid of seven cards, one per Elastic Security rule type: custom query, threshold, event correlation (EQL), indicator match, machine learning, new terms and ES|QL. Each card shows what the rule evaluates as a small icon, one example detection, and an arrow from all cards into a single alerts index with workflow status open, acknowledged and closed.",
          "caption": "Seven rule types, one alerts index, three workflow states.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "Which rule type fires the first time a user logs on over RDP to a host they have not used in the last 14 days?",
          "options": [
            "New terms, with user.name and host.name as the fields and a 14 day history window",
            "Threshold, with a count of 1 grouped by user.name and host.name over 14 days",
            "Indicator match, with user.name matched against a threat indicator index",
            "Custom query, with a KQL query that lists every new user and host pair"
          ],
          "answer": 0,
          "explanation": "A new terms rule alerts when a value or combination appears that was not seen in its history window. A threshold counts matches in the current run, so a count of 1 fires on every RDP logon. Indicator match compares events with threat intelligence, not with your own history. KQL has no memory of earlier results, so a custom query cannot know what is new."
        }
      },
      {
        "type": "matching",
        "id": "es-m1",
        "heading": "Pick the Rule Type for Each Detection",
        "instructions": "Match each detection Brightwater wants to the Elastic Security rule type that implements it best.",
        "pairs": [
          {
            "id": "p1",
            "left": "Alert when one source fails logons against 10 or more different accounts in a run",
            "right": "Threshold, grouped by source.ip with a unique count of user.name"
          },
          {
            "id": "p2",
            "left": "Alert when a local account is created and then added to Administrators on the same host within 15 minutes",
            "right": "Event correlation (EQL) sequence by host.name"
          },
          {
            "id": "p3",
            "left": "Alert when any outbound connection goes to an IP listed in the threat intelligence feed",
            "right": "Indicator match against the threat indicator index"
          },
          {
            "id": "p4",
            "left": "Alert on every successful Remote Desktop logon by an svc_ account",
            "right": "Custom query with a KQL query"
          },
          {
            "id": "p5",
            "left": "Alert the first time a parent and child process pair is seen on a server in 30 days",
            "right": "New terms with a 30 day history window"
          }
        ],
        "explanation": "Counting matches per group, with a minimum number of unique values, is exactly what a threshold rule does. An ordered pair of events on one host is an EQL sequence. Comparing event fields with an indicator index is indicator match. A single condition on single documents is a custom query. Something never seen before in a history window is a new terms rule; neither a query nor a threshold remembers the past.",
        "xp": 20
      },
      {
        "type": "analyst_choice",
        "id": "es-ac1",
        "heading": "Triage: A Threshold Alert from One Source",
        "scenario": "At 22:16 UTC on 17 November the rule \"Brightwater - 25+ failed logons from one source\" (threshold, grouped by source.ip, runs every 5 minutes) raised a high alert for 10.30.8.15 with a count of 212 failures against 48 hosts. 10.30.8.15 is bw-vscan01, the vulnerability scanner. Change ticket CHG-20481 schedules an authenticated scan of the server network from 22:00 to 23:00 every Tuesday, and the IT security team rotated the scanner's credential svc_vscan last week. Every one of the 212 failures is for the account svc_vscan. The event below is one of the failures. Pick your verdict.",
        "event": {
          "id": "evt-es-ac1-001",
          "ts": "2026-11-17T22:12:48.930Z",
          "source": "windows_security",
          "vendor": "Windows Security",
          "event_type": "auth_failure",
          "severity": "medium",
          "hostname": "bw-sql-02",
          "src_ip": "10.30.8.15",
          "description": "Windows Security event 4625 on bw-sql-02, one of the documents counted by the threshold rule.",
          "it_verify_result": "confirmed",
          "it_verify_message": "IT security: bw-vscan01 runs the Tuesday authenticated scan under CHG-20481. The svc_vscan password was rotated on 10 November and the scanner profile was not updated. Fixing the profile now.",
          "raw": {
            "@timestamp": "2026-11-17T22:12:48.930Z",
            "event.code": "4625",
            "event.action": "logon-failed",
            "event.category": ["authentication"],
            "event.type": ["start"],
            "event.provider": "Microsoft-Windows-Security-Auditing",
            "event.outcome": "failure",
            "event.dataset": "system.security",
            "host.name": "bw-sql-02",
            "user.name": "svc_vscan",
            "user.domain": "BRIGHTWATER",
            "source.ip": "10.30.8.15",
            "source.port": 60412,
            "winlog.channel": "Security",
            "winlog.event_data.TargetUserName": "svc_vscan",
            "winlog.event_data.LogonType": "3",
            "winlog.event_data.AuthenticationPackageName": "NTLM",
            "winlog.event_data.WorkstationName": "BW-VSCAN01",
            "winlog.event_data.IpAddress": "10.30.8.15",
            "winlog.event_data.Status": "0xc000006d",
            "winlog.event_data.SubStatus": "0xc000006a",
            "winlog.event_data.FailureReason": "%%2313",
            "winlog.logon.type": "Network",
            "winlog.logon.failure.reason": "Unknown user name or bad password.",
            "winlog.logon.failure.status": "This is either due to a bad username or authentication information",
            "winlog.logon.failure.sub_status": "User logon with misspelled or bad password"
          }
        },
        "correct_verdict": "benign_true_positive",
        "explanation": "The rule did exactly what it was built to do: one source really produced 212 failed logons. The activity behind it is authorized. The source is the scanner, inside its scheduled window, using its own service account, and SubStatus 0xc000006a (right name, wrong password) fits a credential rotated last week and not updated in the scanner profile, which IT confirms. Nothing was tried against other accounts. Close it as benign true positive, link CHG-20481, and do not add a blanket exception for 10.30.8.15: a scanner is a valuable host to an attacker, so if anything add a narrow exception for svc_vscan from 10.30.8.15 during the scan window.",
        "fp_trap": "Why it looks like a false positive: the alert is about a trusted tool. But the failures are real events, correctly counted, so the detection logic is right; what is benign is the cause. A false positive would be the rule matching something that is not a failed logon at all.",
        "xp": 20
      },
      {
        "type": "analyst_choice",
        "id": "es-ac2",
        "heading": "Triage: A Service Account on Remote Desktop",
        "scenario": "At 02:14 UTC on 18 November the custom query rule \"Brightwater - RDP by service account\" fired on bw-ehr-app02, the electronic health record application server. svc_backup runs the nightly backup agent and has no approved interactive use. The source, 10.30.40.77, is bw-ws-0412, the radiology workstation that failed logons against 31 accounts on bw-fs-01 between 01:52 and 01:58 and then logged on to bw-fs-01 as svc_backup at 02:03. No change ticket mentions svc_backup or bw-ehr-app02. The event below is the alert's source document. Pick your verdict.",
        "event": {
          "id": "evt-es-ac2-001",
          "ts": "2026-11-18T02:14:37.215Z",
          "source": "windows_security",
          "vendor": "Windows Security",
          "event_type": "auth_success",
          "severity": "high",
          "hostname": "bw-ehr-app02",
          "src_ip": "10.30.40.77",
          "description": "Windows Security event 4624 on bw-ehr-app02, the source document of the alert.",
          "mitre_technique": "T1021.001",
          "it_verify_result": "unverified",
          "it_verify_message": "IT: no maintenance planned on bw-ehr-app02 tonight, and nobody in IT uses svc_backup to log on.",
          "raw": {
            "@timestamp": "2026-11-18T02:14:37.215Z",
            "event.code": "4624",
            "event.action": "logged-in",
            "event.category": ["authentication"],
            "event.type": ["start"],
            "event.outcome": "success",
            "event.dataset": "system.security",
            "host.name": "bw-ehr-app02",
            "user.name": "svc_backup",
            "user.domain": "BRIGHTWATER",
            "source.ip": "10.30.40.77",
            "source.port": 52210,
            "winlog.channel": "Security",
            "winlog.event_data.TargetUserName": "svc_backup",
            "winlog.event_data.TargetDomainName": "BRIGHTWATER",
            "winlog.event_data.LogonType": "10",
            "winlog.event_data.AuthenticationPackageName": "Negotiate",
            "winlog.event_data.LogonProcessName": "User32",
            "winlog.event_data.WorkstationName": "BW-WS-0412",
            "winlog.event_data.IpAddress": "10.30.40.77",
            "winlog.event_data.TargetLogonId": "0x1f6a2c3",
            "winlog.logon.type": "RemoteInteractive",
            "winlog.logon.id": "0x1f6a2c3"
          }
        },
        "correct_verdict": "true_positive",
        "explanation": "A service account with no interactive use opened a Remote Desktop session (logon type 10, RemoteInteractive) on a clinical server, from the same workstation that sprayed 31 accounts minutes earlier and then got in as svc_backup at 02:03. The chain spray, success, lateral RDP is consistent, nobody in IT claims it, and no ticket covers it. That is a true positive and an incident: disable or reset svc_backup, isolate bw-ws-0412, and look on bw-ehr-app02 for what the session did next (process, account and group events from logon ID 0x1f6a2c3).",
        "xp": 25
      },
      {
        "type": "log_analysis",
        "id": "es-la2",
        "heading": "Read the Document: A Change to Local Administrators",
        "context": "Mira opened Timeline on bw-ehr-app02 after the svc_backup RDP logon at 02:14:37. At 02:18:55 a 4720 on the same host shows a local account helpdesk_tmp created with SID S-1-5-21-3021187643-1849566372-2299475510-1009. The document below follows seven seconds later.",
        "event": {
          "id": "evt-es-la2-001",
          "ts": "2026-11-18T02:19:02.660Z",
          "source": "windows_security",
          "vendor": "Windows Security",
          "event_type": "group_modify",
          "severity": "high",
          "hostname": "bw-ehr-app02",
          "description": "Windows Security event 4732 on bw-ehr-app02.",
          "mitre_technique": "T1098.007",
          "raw": {
            "@timestamp": "2026-11-18T02:19:02.660Z",
            "event.code": "4732",
            "event.action": "added-member-to-group",
            "event.category": ["iam"],
            "event.type": ["group", "change"],
            "event.outcome": "success",
            "event.dataset": "system.security",
            "host.name": "bw-ehr-app02",
            "user.name": "svc_backup",
            "user.domain": "BRIGHTWATER",
            "group.name": "Administrators",
            "winlog.channel": "Security",
            "winlog.event_data.SubjectUserName": "svc_backup",
            "winlog.event_data.SubjectDomainName": "BRIGHTWATER",
            "winlog.event_data.SubjectLogonId": "0x1f6a2c3",
            "winlog.event_data.TargetUserName": "Administrators",
            "winlog.event_data.TargetDomainName": "Builtin",
            "winlog.event_data.TargetSid": "S-1-5-32-544",
            "winlog.event_data.MemberName": "-",
            "winlog.event_data.MemberSid": "S-1-5-21-3021187643-1849566372-2299475510-1009"
          }
        },
        "questions": [
          {
            "question": "Who was added to the group?",
            "options": [
              "helpdesk_tmp: MemberSid ends in -1009, the SID of the local account created at 02:18:55",
              "svc_backup: user.name names the account that was added to the local group",
              "Administrators: TargetUserName names the account that received new rights",
              "Nobody can tell, because MemberName is - and the event has no other member field"
            ],
            "answer": 0,
            "explanation": "MemberName is - because the member is a local account, so MemberSid is the name you get, and it matches the SID of helpdesk_tmp from the 4720 seven seconds earlier. user.name (from SubjectUserName) is the account that made the change. TargetUserName is the group, which the pipeline copies into group.name.",
            "xp": 10
          },
          {
            "question": "How do you tie this change to the 02:14:37 Remote Desktop session?",
            "options": [
              "SubjectLogonId 0x1f6a2c3 equals the logon ID of that 4624, so the same session made the change",
              "TargetSid S-1-5-32-544 is unique to sessions opened over Remote Desktop on a server",
              "event.action added-member-to-group is only written when a change comes over RDP",
              "The two events share host.name, which proves they came from the same logon session"
            ],
            "answer": 0,
            "explanation": "The logon ID is the session's identifier: SubjectLogonId 0x1f6a2c3 on the 4732 matches TargetLogonId and winlog.logon.id on the 4624, so the RDP session made the change. S-1-5-32-544 is the well-known SID of the built-in Administrators group on every Windows machine. event.action describes the change, not how the session arrived. Many sessions run on one host at once, so host.name alone proves nothing.",
            "xp": 10
          },
          {
            "question": "Which Lens view from the reading would have shown this row?",
            "options": [
              "The local group changes table: event.code 4732 or 4733 and group.name Administrators",
              "The failed logons chart: event.code 4625 broken down by Top 5 values of user.name",
              "The disabled accounts table: event.code 4625 with SubStatus 0xc0000072",
              "The service account RDP table: event.code 4624 with LogonType 10 and svc_ accounts"
            ],
            "answer": 0,
            "explanation": "A 4732 on group.name Administrators is exactly what the group changes view lists, with SubjectUserName and MemberSid as columns. The other three views query logon events (4625 and 4624) and would never contain a group change, although the service account RDP view did show the session that led to it.",
            "xp": 10
          }
        ]
      },
      {
        "type": "reading",
        "id": "es-r8",
        "heading": "A Hunt on Elastic: Hypothesis, Queries, Pivots",
        "content": L(
          "**What this is.** Hunting is a search for activity that no rule has alerted on, started from a hypothesis (a testable statement about what an attacker might be doing). On Elastic you hunt with Discover and KQL for documents, ES|QL for numbers, EQL for order, and Timeline to keep the evidence together.",
          "**What you will be able to do.** Turn a hypothesis into a chain of queries and pivots on Elastic, decide what each result means, and leave behind a detection and a written record.",
          "",
          "### 1. Write a hypothesis you can test",
          "",
          "A good hypothesis names a behavior, a place and the data that would show it: \"Someone who guessed a password on our network has used a service account over Remote Desktop to reach a clinical server and given themselves local admin rights. Windows Security logs from servers would show it as 4625 bursts, a 4624 type 10 by an svc_ account and a 4732.\" Check first that the data exists for the period: the data stream, the hosts, the ILM retention.",
          "",
          "### 2. Start wide with numbers (ES|QL)",
          "",
          "```",
          "FROM logs-system.security-*",
          "| WHERE event.code == \"4625\"",
          "| STATS failures = COUNT(*), accounts = COUNT_DISTINCT(user.name) BY source.ip",
          "| SORT accounts DESC",
          "| LIMIT 10",
          "```",
          "",
          "Sort by distinct accounts, not by failures: a phone with a stale password tops the failure count and means nothing.",
          "",
          "### 3. Pivot on what stands out (Discover, KQL)",
          "",
          "Each answer gives the next question. A pivot is taking one value from a result (an IP, an account, a host, a logon ID) and using it as the filter of the next query.",
          "",
          "| Pivot | Query | What it answers |",
          "|---|---|---|",
          "| Source to success | event.code : \"4624\" and source.ip : \"<ip>\" | Did any guess work, and as whom? |",
          "| Account to hosts | user.name : \"<account>\" and event.code : \"4624\" | Where else did that account log on, and with which logon type? |",
          "| Host to changes | host.name : \"<host>\" and event.category : \"iam\" | Were accounts or groups changed there? |",
          "| Session to actions | winlog.event_data.SubjectLogonId : \"<id>\" | What did that one session do? |",
          "",
          "### 4. Prove the order (EQL)",
          "",
          "```",
          "sequence by host.name with maxspan=30m",
          "  [authentication where event.code == \"4624\" and winlog.event_data.LogonType == \"10\"]",
          "  [iam where event.code == \"4720\"]",
          "  [iam where event.code == \"4732\"]",
          "```",
          "",
          "Run it in Timeline's Correlation tab (EQL) over the whole hunting period, not just the night you looked at: a sequence that matches on another host is a second incident.",
          "",
          "### 5. Conclude and leave something behind",
          "",
          "- Write what you looked at, for which period, what you found and what you ruled out. \"No other host matched the sequence over 30 days\" is a result.",
          "- Turn the best query into a rule: the EQL sequence as an event correlation rule, the ES|QL count as a threshold or ES|QL rule. Test it against the hunt's own data before enabling it.",
          "- Hand confirmed findings to incident response as a case, with the Timeline attached.",
          "",
          "### Pitfalls",
          "",
          "- Confirmation bias: look for the evidence that would disprove the hypothesis, such as an approved change.",
          "- Gaps: a host with no data in the period cannot be ruled out, only marked as not visible.",
          "- Time zones: write every time in UTC in the record."
        ),
        "diagram": "flowchart LR\n  H[Hypothesis] --> D[Check the data exists]\n  D --> S[\"ES|QL: distinct accounts per source\"]\n  S --> P1[KQL pivot: source to success]\n  P1 --> P2[KQL pivot: account to hosts]\n  P2 --> P3[KQL pivot: host and session to changes]\n  P3 --> E[EQL sequence across all hosts]\n  E --> R[Record, rule and case]",
        "diagramCaption": "The hunt's chain of questions on Elastic",
        "image": {
          "src": "/lesson-images/elastic/hunt-pivot-map.svg",
          "alt": "Pivot map of a hunt: a hypothesis card at the top, then a chain of four boxes linked by the value carried between them, a source IP leading to a successful logon, an account leading to a host, a logon ID leading to a group change, and an EQL sequence box at the end checking every host. Each box names the query language used: ES|QL, KQL or EQL.",
          "caption": "Every pivot carries one value from the last answer into the next question.",
          "credit": "Figure authored for this course."
        },
        "checkpoint": {
          "question": "Your ES|QL hunt sorts sources by failures. The top row is one IP with 58 failures for one account. What does that tell you?",
          "options": [
            "Little on its own: one account failing many times is often a stale saved password",
            "A password spray, because spraying always produces the most failures per source",
            "Nothing at all, because ES|QL cannot count failures per source IP correctly",
            "That the account is disabled, because only disabled accounts fail that often"
          ],
          "answer": 0,
          "explanation": "Many failures for one account is the shape of a device retrying an old password or a brute force on one account; it needs its context checked, and a spray shows up as many distinct accounts from one source instead. ES|QL counts per source correctly, and a disabled account is identified by its SubStatus, not by how often it fails."
        }
      },
      {
        "type": "ordering",
        "id": "es-o1",
        "heading": "Put the Hunt in Order",
        "instructions": "Mira is starting a new hunt for password guessing that turned into admin access on any server. Put her steps in the order she should take them.",
        "items": [
          { "id": "s1", "text": "Write the hypothesis and the events that would show it (4625 bursts, 4624 type 10 by an svc_ account, 4732)" },
          { "id": "s2", "text": "Confirm the Security data stream covers every server for the hunting period" },
          { "id": "s3", "text": "Run an ES|QL count of distinct accounts per source over the period" },
          { "id": "s4", "text": "Pivot in Discover from each top source to its successful logons, then to the hosts those accounts reached" },
          { "id": "s5", "text": "Run an EQL sequence of RDP logon, account creation and group change by host across all servers" },
          { "id": "s6", "text": "Write up the findings and ruled-out areas, then turn the sequence into an event correlation rule" }
        ],
        "correct_order": ["s1", "s2", "s3", "s4", "s5", "s6"],
        "explanation": "A hunt starts from a testable hypothesis and a check that the data exists, otherwise a clean result means nothing. It then goes wide with numbers to find outliers, narrows with pivots that each carry one value forward, proves the order of events with a sequence across every host, and ends with a record and a detection so the same behavior alerts next time.",
        "xp": 15
      },
      {
        "type": "written_report",
        "id": "es-wr1",
        "heading": "Write the Hunt Record for 18 November",
        "context": "Facts from the night. 01:52 to 01:58 UTC: bw-ws-0412 (10.30.40.77) failed network logons against 31 accounts on bw-fs-01, including the disabled contractor account a.feld (SubStatus 0xc0000072). 02:03:12: svc_backup logged on to bw-fs-01 from 10.30.40.77 (4624 type 3). 02:14:37: svc_backup opened a Remote Desktop session on bw-ehr-app02 from 10.30.40.77 (4624 type 10, logon ID 0x1f6a2c3). 02:18:55: the same session (SubjectLogonId 0x1f6a2c3) created the local account helpdesk_tmp there (4720). 02:19:02: the same session added helpdesk_tmp (MemberSid ending -1009) to local Administrators (4732). The EQL sequence over 30 days found no other host. IT confirms no planned work.",
        "prompt": "Write the hunt record: the hypothesis, the data and period you searched, the queries you ran (name the language of each), what you found with times and evidence, what you ruled out, the actions you recommend, and the detection you will create.",
        "rubricHints": [
          "State the hypothesis and the data stream and period searched",
          "Name each query and its language: ES|QL count, KQL pivots, EQL sequence",
          "Give the chain with UTC times: spray, svc_backup success, RDP to bw-ehr-app02, helpdesk_tmp created and added to Administrators",
          "Say what was ruled out (no other host matched over 30 days) and recommend actions and a rule"
        ],
        "referenceIocs": [
          "bw-ws-0412",
          "10.30.40.77",
          "svc_backup",
          "bw-ehr-app02",
          "helpdesk_tmp",
          "a.feld",
          "0x1f6a2c3"
        ],
        "minWords": 140,
        "explanation": "A strong record reads like this: \"Hypothesis: a guessed password was used to reach a clinical server over RDP and gain local admin. Data: logs-system.security-* for all servers, 30 days. ES|QL: COUNT_DISTINCT(user.name) BY source.ip for 4625 put 10.30.40.77 (bw-ws-0412) first with 31 accounts between 01:52 and 01:58 UTC on 18 November, one of them the disabled a.feld. KQL pivots: 4624 from 10.30.40.77 showed svc_backup on bw-fs-01 at 02:03:12 (type 3) and on bw-ehr-app02 at 02:14:37 (type 10, logon ID 0x1f6a2c3); SubjectLogonId 0x1f6a2c3 created helpdesk_tmp at 02:18:55 and added it to Administrators at 02:19:02. EQL sequence (RDP logon, 4720, 4732 by host, 30m) over 30 days matched only bw-ehr-app02. Ruled out: no other host, no change ticket. Actions: disable svc_backup and helpdesk_tmp, isolate bw-ws-0412, investigate bw-ehr-app02 from the session onward, reset passwords of the sprayed accounts. Detection: the sequence as an event correlation rule and the service account RDP custom query.\" Naming the language of each query lets the next analyst rerun the hunt exactly.",
        "xp": 40
      }
    ]
  }
];

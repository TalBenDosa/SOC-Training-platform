/**
 * Wave 2, roadmap item 1, AI track: the change calendar is evidence, not a sentence in the alert.
 * One small mission per verdict that used to say "change record X approves this work". The learner
 * checks the calendar (with near misses) against the event and names the covering record before the
 * verdict task. Built with changeCheck() (src/lib/missions/rooms/changeCheck.ts).
 */
import { changeCheck } from "./changeCheck";

// ─── shadow-ai-detection (shai-ac1) ──────────────────────────────────────────
export const SHAI_CHANGE = changeCheck({
  id: "shai-cv1",
  heading: "Find the Change That Covers the Upload",
  story: "Before you decide on the upload alert below, Northwick's rule is that a planned use of an AI tool is cleared by a change record, not by the user's word. Pull the AI changes from the change calendar and match one to this transaction, or find that none matches.",
  eventTitle: "The alert row (Zscaler web log, summarized)",
  event: [
    "datetime            user                                 devicehostname  hostname                 appname         requestmethod  requestsize",
    "2026-11-16 11:05:48 c.reyes@northwick-logistics.example  NWL-LT-0211     assist.loadwise.example  Loadwise Assist POST           2318440",
    "",
    "Entra ID groups of c.reyes: sg-all-staff, sg-customer-service, sg-cs-ai-pilot",
  ].join("\n"),
  calendarTitle: "Change calendar export, category AI tools, Northwick Logistics",
  calendar: [
    "number    state        approved    window (UTC)                  service / host                         scope (who)",
    "CHG-2279  Closed       2026-09-29  2026-10-01 to 2026-10-31      Loadwise Assist (assist.loadwise.example)  sg-cs-ai-pilot (Customer Service pilot, phase 0)",
    "CHG-2288  Implement    2026-11-02  2026-11-03 to 2026-12-19      Loadwise Assist (assist.loadwise.example)  sg-fin-ai-pilot (Finance pilot)",
    "CHG-2291  Implement    2026-11-02  2026-11-03 to 2026-12-19      Loadwise Assist (assist.loadwise.example)  sg-cs-ai-pilot (Customer Service pilot, phase 1)",
    "CHG-2302  Implement    2026-11-12  2026-11-13 to 2026-11-27      Parcelbot Summarizer (app.parcelbot.example)  sg-customer-service",
  ].join("\n"),
  covering: ["CHG-2291"],
  nearMisses: [
    { id: "CHG-2279", say: "Right tool and right group, but look at its window and its state: phase 0 ended on 31 October." },
    { id: "CHG-2288", say: "Right tool and an open window, but check the group it covers against c.reyes's groups." },
    { id: "CHG-2302", say: "That change is for another AI tool. Compare its host with the hostname in the row." },
  ],
  closest: "CHG-2279",
  whyAnswer: "Its window does not include the event time",
  whyCoach: "CHG-2279 names the same host and the same pilot group. Read the dates.",
  hint: "Three checks per record: the host, the group the user is in, and the date of the row.",
  where: "The Entra groups line under the alert row, then the scope and window columns of the calendar.",
  worked: "**CHG-2291**: Loadwise Assist, group sg-cs-ai-pilot (c.reyes is a member), window 3 November to 19 December, approved. CHG-2279 is the same tool and group but its window closed on 31 October; CHG-2288 covers the Finance pilot group; CHG-2302 is another tool.",
  debrief: "A change record clears an alert only when it covers this host, this account and this time, and it is approved. Expired phases and the neighbor team's pilot are the usual near misses; an analyst who reads only the tool name would have closed this on the wrong record, or on a record that would not have covered it at all.",
});

// ─── ai-siem-source-integration (aisiem-ac2) ────────────────────────────────
export const AISIEM_CHANGE = changeCheck({
  id: "aisiem-cv1",
  heading: "Find the Change That Covers Tuesday's Logging Change",
  story: "Before the Tuesday afternoon verdict below, check whether the logging change was planned. Garrowby's change calendar for the AI platform is exported below. A delete of the invocation logging configuration is cleared only by a record that covers this Region, this bucket, this role session and this time.",
  eventTitle: "The two rule matches (CloudTrail, summarized)",
  event: [
    "eventTime             eventName                                  awsRegion  userIdentity.arn                                                       sourceIPAddress  bucketName",
    "2026-11-24T14:05:02Z  DeleteModelInvocationLoggingConfiguration  eu-west-1  arn:aws:sts::111122223333:assumed-role/gm-platform-admin/t.lindqvist  198.51.100.24    -",
    "2026-11-24T14:08:19Z  PutModelInvocationLoggingConfiguration     eu-west-1  arn:aws:sts::111122223333:assumed-role/gm-platform-admin/t.lindqvist  198.51.100.24    gm-ai-logs-euw1",
  ].join("\n"),
  calendarTitle: "Change calendar export, AI platform, Garrowby Mutual",
  calendar: [
    "number    state       approved    window (UTC)                    change                                                        implementer (role)",
    "CHG-2287  Closed      2026-11-20  2026-11-24 09:00 to 11:00       Rotate the KMS key of bucket gm-ai-logs-euw1                  s.adeyemi (gm-security-admin)",
    "CHG-2289  Cancelled   2026-11-13  2026-11-17 13:00 to 16:00       Move Bedrock invocation logs, eu-west-1, to gm-ai-logs-euw1   t.lindqvist (gm-platform-admin)",
    "CHG-2290  Scheduled   2026-11-23  2026-11-25 13:00 to 16:00       Move Bedrock invocation logs, eu-central-1, to gm-ai-logs-euc1  t.lindqvist (gm-platform-admin)",
    "CHG-2291  Implement   2026-11-23  2026-11-24 13:00 to 16:00       Move Bedrock invocation logs, eu-west-1, to gm-ai-logs-euw1   t.lindqvist (gm-platform-admin)",
    "",
    "CHG-2289 note: postponed by the requester, replaced by CHG-2291.",
  ].join("\n"),
  covering: ["CHG-2291"],
  nearMisses: [
    { id: "CHG-2289", say: "Same move, same engineer, but its window was a week earlier and it was cancelled. Read the note under the table." },
    { id: "CHG-2290", say: "Same engineer and same kind of change, but compare the Region and the bucket with the event, and the date." },
    { id: "CHG-2287", say: "That change touches the same bucket, but it is a key rotation by another role, finished before noon." },
  ],
  closest: "CHG-2290",
  whyAnswer: "It names another host or resource",
  whyCoach: "CHG-2290 is the same engineer's change. Compare its Region and bucket with the event's awsRegion and bucketName.",
  hint: "Four values from the event: Region, bucket, role session, time. A covering record matches all four.",
  where: "The awsRegion, bucketName and userIdentity.arn columns, then each calendar row.",
  worked: "**CHG-2291**: eu-west-1 to gm-ai-logs-euw1, t.lindqvist in gm-platform-admin, 24 November 13:00 to 16:00, approved on Monday. CHG-2290 is the eu-central-1 move to gm-ai-logs-euc1 (another resource, and tomorrow); CHG-2289 is the cancelled first attempt; CHG-2287 is a key rotation by another role.",
  debrief: "A rule on logging changes fires on planned work every week, which is why its alerts are so easy to close on a guess. The record that clears it must name the same Region and resource, the same role session and a window that holds the event. A sister change for another Region is the near miss that trips most analysts.",
});

// ─── ai-agent-activity-monitoring (agmon-ac1) ───────────────────────────────
export const AGMON_CHANGE = changeCheck({
  id: "agmon-cv1",
  heading: "Find the Change That Added the Tool",
  story: "The New tool rule fired on send_itinerary_mail (below). A new tool is cleared only by a change record that adds that tool to this agent, deployed by the release pipeline, and approved. Ostrava's change calendar for the agents is exported below.",
  eventTitle: "The alert span and the deployment calls (OTel span, CloudTrail, summarized)",
  event: [
    "span   2026-11-19T09:12:31Z  execute_tool send_itinerary_mail  gen_ai.agent.name=trip-rebooker  alias LIVE4K9ZT1",
    "",
    "eventTime             eventName               userIdentity.arn                                                         sourceIPAddress  request",
    "2026-11-18T13:05:40Z  UpdateAgentActionGroup  arn:aws:sts::730591428816:assumed-role/ostrava-agent-deploy/release-pipeline  198.51.100.24  agent trip-rebooker, actionGroupName itinerary-mail",
    "2026-11-18T16:20:12Z  UpdateAgentAlias        arn:aws:sts::730591428816:assumed-role/ostrava-agent-deploy/release-pipeline  198.51.100.24  agent trip-rebooker, alias LIVE4K9ZT1",
  ].join("\n"),
  calendarTitle: "Change calendar export, AI agents, Ostrava Travel",
  calendar: [
    "number    state      decided     window (UTC)                  change                                                           deploy by",
    "CHG-2284  Implement  2026-11-16  2026-11-18 12:00 to 18:00     hotel-concierge: add action group itinerary-mail (send_itinerary_mail)  release-pipeline",
    "CHG-2288  Rejected   2026-11-16  2026-11-18 12:00 to 18:00     trip-rebooker: add send_itinerary_mail to action group rebooking   manual console",
    "CHG-2291  Implement  2026-11-17  2026-11-18 12:00 to 18:00     trip-rebooker: add action group itinerary-mail (send_itinerary_mail)  release-pipeline",
    "CHG-2296  Scheduled  2026-11-18  2026-11-25 12:00 to 18:00     trip-rebooker: model version upgrade                              release-pipeline",
    "",
    "CHG-2288 CAB note: rejected, raise again as a separate action group through the pipeline.",
  ].join("\n"),
  covering: ["CHG-2291"],
  nearMisses: [
    { id: "CHG-2288", say: "It names the right agent and tool, but read its state and the CAB note." },
    { id: "CHG-2284", say: "Same action group name and tool, but for another agent. Compare it with gen_ai.agent.name." },
    { id: "CHG-2296", say: "Right agent, but it is a model upgrade next week, not a new tool." },
  ],
  closest: "CHG-2288",
  whyAnswer: "It was not approved",
  whyCoach: "CHG-2288 names trip-rebooker and send_itinerary_mail. Read the state column and the note under the table.",
  hint: "Match the agent name, the action group, the deploying identity and the window, and check the state.",
  where: "gen_ai.agent.name in the span, actionGroupName and the session name in CloudTrail, then the calendar's state column.",
  worked: "**CHG-2291**: trip-rebooker gets action group itinerary-mail, deployed by release-pipeline on 18 November 12:00 to 18:00, and the CloudTrail calls match it (13:05 and 16:20 from ostrava-agent-deploy/release-pipeline). CHG-2288 named the same tool but was rejected; CHG-2284 is for hotel-concierge; CHG-2296 is next week's model upgrade.",
  debrief: "For an agent, the change that clears a new tool must match the agent, the tool and the way it was deployed. A rejected request for the same tool is a classic near miss: had the tool arrived through the console instead of the pipeline, CHG-2288 would point at an unapproved change, not a covered one.",
});

// ─── llm-api-access-monitoring (llmapi-ac1) ─────────────────────────────────
export const LLMAPI_CHANGE = changeCheck({
  id: "llmapi-cv1",
  heading: "Find the Change That Covers the Direct Call",
  story: "The rule for Bedrock calls that skip the gateway fired (below). Direct calls are allowed only under an approved change for a named role, source and week. Brightwater's change calendar for the AI platform is exported below.",
  eventTitle: "The alert record (CloudTrail, summarized)",
  event: [
    "eventTime             eventName    awsRegion  userIdentity.arn                                                  sourceIPAddress  modelId",
    "2026-11-04T14:06:12Z  InvokeModel  eu-west-1  arn:aws:sts::480216593307:assumed-role/ml-eval-batch/t.lindqvist  203.0.113.88     eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  ].join("\n"),
  calendarTitle: "Change calendar export, AI platform, Brightwater",
  calendar: [
    "number    state      approved by  window (UTC)                role                 source            change",
    "CHG-2286  Closed     i.okafor     2026-10-27 to 2026-10-30    ml-eval-batch        203.0.113.88      Model evaluation run, about 1,200 direct calls",
    "CHG-2290  Implement  i.okafor     2026-11-02 to 2026-11-30    svc-apim-gateway     gateway subnet    Provisioned throughput for the gateway",
    "CHG-2291  Implement  i.okafor     2026-11-03 to 2026-11-06    ml-eval-batch        203.0.113.88      Model evaluation run, about 1,500 direct calls",
    "CHG-2294  Scheduled  i.okafor     2026-11-02 to 2026-11-13    ds-notebook-runner   203.0.113.90      Data science notebooks, direct calls for prototyping",
  ].join("\n"),
  covering: ["CHG-2291"],
  nearMisses: [
    { id: "CHG-2286", say: "Same role, same source, same kind of run, but read its window: it ended on 30 October." },
    { id: "CHG-2294", say: "Its window includes the date, but compare its role and source with the event." },
    { id: "CHG-2290", say: "That change is for the gateway's own role. The alert is about a call that did not come through the gateway." },
  ],
  closest: "CHG-2286",
  whyAnswer: "Its window does not include the event time",
  whyCoach: "CHG-2286 has the right role and source. Compare its dates with eventTime.",
  hint: "Role from the ARN, source address, date. One record matches all three.",
  where: "The assumed-role name in userIdentity.arn, sourceIPAddress and eventTime, then the calendar.",
  worked: "**CHG-2291**: role ml-eval-batch, source 203.0.113.88, 3 to 6 November, approved. CHG-2286 is last week's run (expired); CHG-2294 covers another role and address; CHG-2290 is the gateway's own change.",
  debrief: "An exception to a gateway-only rule is a time-boxed promise: this role, from this address, this week. The run that came before is the near miss, and the reason to read the window every time: a key or role that keeps calling after its change closed is exactly what this rule is for.",
});

// ─── anomalous-function-calling (fcall-ac2) ─────────────────────────────────
export const FCALL_CHANGE = changeCheck({
  id: "fcall-cv1",
  heading: "Match the Batch to Its Approval",
  story: "The rule for an unusually large create_payment_batch fired (below). Larkspur's rule for payment batches over the baseline: the batch is cleared only by a workflow change that a second person approved, with the same count and total, before the call. The payment workflow export for the day is below.",
  eventTitle: "The alert span and the database audit row (summarized)",
  event: [
    "span  2026-10-30T16:30:05Z  execute_tool create_payment_batch  user.id=h.okafor@larkspurbank.example",
    "      arguments: batch_ref LB-PB-20261030-07, change_ref CHG-47990, payment_count 212, total_amount 1284300.00, currency GBP",
    "sql   2026-10-30T16:30:05Z  EX pay.usp_CreatePaymentBatch  server_principal_name svc_ledgerline  client_ip 10.60.14.21  payment_count 212",
  ].join("\n"),
  calendarTitle: "Payment workflow export, change requests, 30 October",
  calendar: [
    "number     raised by  approved by    approved at (UTC)  payments  total (GBP)     purpose",
    "CHG-47985  h.okafor   m.lindqvist    2026-10-30 11:02   40        212,880.40      Weekly supplier run",
    "CHG-47988  h.okafor   m.lindqvist    2026-10-30 15:40   210       1,270,150.00    Month-end supplier run, first draft (withdrawn 16:05)",
    "CHG-47990  h.okafor   m.lindqvist    2026-10-30 16:12   212       1,284,300.00    Month-end supplier run",
    "CHG-47991  h.okafor   h.okafor       2026-10-30 16:14   212       1,284,300.00    Month-end supplier run (resubmitted)",
  ].join("\n"),
  covering: ["CHG-47990"],
  nearMisses: [
    { id: "CHG-47991", say: "Same count and total, but read who approved it: the requester approved her own change." },
    { id: "CHG-47988", say: "Compare the count and the total with the arguments, and read the purpose column: it was withdrawn." },
    { id: "CHG-47985", say: "That is the weekly run, 40 payments. The batch in the alert holds 212." },
  ],
  closest: "CHG-47991",
  whyOptions: ["It names another host or resource", "Its window does not include the event time", "It names another account or role", "It has no second-person approval"],
  whyAnswer: "It has no second-person approval",
  whyCoach: "CHG-47991 has the same values. Compare the raised by and approved by columns.",
  hint: "The span carries a change reference: check that the record it names really matches the call, and that a second person approved it before 16:30.",
  where: "The arguments line of the span, then the count, total, approver and time columns of the export.",
  worked: "**CHG-47990**: 212 payments, 1,284,300.00 GBP, raised by h.okafor and approved by m.lindqvist at 16:12, before the 16:30 call; the span's change_ref and the audit row's count agree. CHG-47991 has the same values but h.okafor approved her own resubmission; CHG-47988 was a withdrawn draft with other values; CHG-47985 is the weekly run.",
  debrief: "A reference carried in the tool arguments is a claim, not a proof: anyone who can steer the agent can type a change number into a prompt. The check is to open that record and compare count, total, approver and time with the executed call, and a self-approved duplicate is the near miss that four-eyes rules exist to catch.",
});

// ─── ai-detection-rules (airule-ac1) ────────────────────────────────────────
export const AIRULE_CHANGE = changeCheck({
  id: "airule-cv1",
  heading: "Find the Request That Covers the Upload",
  story: "Pellham's threshold rule Large upload to AI and ML Applications fired for h.sayeed (below). Bulk uploads to an AI service are cleared only by an approved service request that covers this service, this team and these days. The library's service request export is below.",
  eventTitle: "The alert (Zscaler web log, summarized) and the user",
  event: [
    "datetime             user                 devicehostname  hostname                   requestmethod  requestsize",
    "2026-11-18 10:42:07  h.sayeed@pellham.example  PEL-LIB-L0231  scribe.pellham-ai.example  POST           18874368",
    "",
    "Directory: h.sayeed, team lead, Library Digital Collections",
  ].join("\n"),
  calendarTitle: "Service request export, AI services, Pellham University Library",
  calendar: [
    "number       state     approved by  window             service                     team (lead)",
    "RITM-20377  Closed    DPO          2026-11-03 to 07   scribe.pellham-ai.example   Digital Collections (h.sayeed)",
    "RITM-20418  Approved  DPO          2026-11-17 to 21   scribe.pellham-ai.example   Digital Collections (h.sayeed)",
    "RITM-20425  Approved  DPO          2026-11-16 to 27   scribe.pellham-ai.example   Special Collections (r.mbeki)",
    "RITM-20431  Approved  DPO          2026-11-17 to 21   ocr.pellham-ai.example      Digital Collections (h.sayeed)",
  ].join("\n"),
  covering: ["RITM-20418"],
  nearMisses: [
    { id: "RITM-20377", say: "Same service and team, but read its window." },
    { id: "RITM-20425", say: "Right service and dates, but another team. Compare the team with the user's directory line." },
    { id: "RITM-20431", say: "Right team and dates, but compare its service with the hostname in the row." },
  ],
  closest: "RITM-20431",
  whyAnswer: "It names another host or resource",
  whyCoach: "RITM-20431 is the same team and the same days. Compare its service with the hostname.",
  hint: "The service, the team and the day. One request matches all three.",
  where: "hostname and datetime in the row, the directory line, then the service, team and window columns.",
  worked: "**RITM-20418**: scribe.pellham-ai.example, Digital Collections led by h.sayeed, 17 to 21 November, approved by the DPO. RITM-20431 covers the OCR service; RITM-20425 covers Special Collections; RITM-20377 closed on 7 November.",
  debrief: "A request clears a volume alert only for the service, the team and the dates it names. When the same team has several requests open, the one for the sister service is the trap: it would make the alert look covered while the bytes went somewhere else.",
});

// ─── ai-incident-response-process (aiir-ac2) ────────────────────────────────
export const AIIR_CHANGE = changeCheck({
  id: "aiir-cv1",
  heading: "Find the Incident Task That Covers the Connector Change",
  story: "02:31, the night of the June incident. The kill-switch rule AI connector disabled or removed fired (below). During an incident, a containment action is covered by an approved task in the incident ticket, not by a change record. INC-4471's task list is exported below.",
  eventTitle: "The alert record (Claude Activity Feed, summarized)",
  event: [
    "created_at            type                               actor.email_address                  actor.ip_address",
    "2026-06-09T02:31:44Z  claude_gdrive_integration_deleted  d.marchetti@solvane-airlines.example  203.0.113.40",
    "",
    "203.0.113.40 is Solvane's corporate internet egress.",
  ].join("\n"),
  calendarTitle: "INC-4471 task list (incident lead: Ines Okafor)",
  calendar: [
    "task        logged  assigned to   approved by  action",
    "INC4471-T2  02:12   r.haddad      i.okafor     Preserve: export the Activity Feed and the assistant's chat logs for 8 and 9 June",
    "INC4471-T3  02:24   d.marchetti   i.okafor     Contain: disable the Google Drive integration in the production organization",
    "INC4471-T4  02:27   d.marchetti   pending      Contain: disable the Slack connector",
    "INC4471-T5  02:29   r.haddad      i.okafor     Contain: disable the Google Drive integration in the staging organization",
  ].join("\n"),
  covering: ["INC4471-T3", "T3", "task 3"],
  nearMisses: [
    { id: "INC4471-T4", say: "Same administrator, but another connector, and the approval is still pending." },
    { id: "INC4471-T5", say: "Same connector, but another organization, assigned to another administrator. Compare with the actor." },
    { id: "INC4471-T2", say: "That task preserves evidence; it does not change a connector." },
  ],
  closest: "INC4471-T5",
  whyAnswer: "It names another account or role",
  whyCoach: "INC4471-T5 disables the same kind of integration. Compare who it is assigned to with actor.email_address.",
  hint: "The connector type, the actor and the time. A task covers the action only if all three match and it is approved.",
  where: "type and actor.email_address in the record, then the assigned to, approved by and action columns.",
  worked: "**INC4471-T3**: disable the Google Drive integration in production, assigned to d.marchetti, approved by the incident lead at 02:24; the record is d.marchetti from the corporate egress at 02:31. T5 is the staging organization and r.haddad; T4 is the Slack connector and not yet approved; T2 is evidence preservation.",
  debrief: "Inside an incident the change calendar is the incident ticket. The kill-switch rule still fires on your own team's containment, and the record that clears it is the approved task with the same actor and the same object. Logging the alert against that task keeps the timeline honest: anyone reading it later sees containment, not a second attacker.",
});

// ─── ai-api-key-abuse (aikey-ac2) ───────────────────────────────────────────
export const AIKEY_CHANGE = changeCheck({
  id: "aikey-cv1",
  heading: "Find the Ticket That Covers the Spike",
  story: "Wednesday, 10:20 UTC. The new rule on hourly output tokens per principal fired (below), two days after the leaked key was deactivated. A spike is cleared only by a ticket that names this principal, this source and this hour. Quillfire's release tickets for the week are below.",
  eventTitle: "The alert record (CloudTrail, summarized)",
  event: [
    "eventTime             eventName        awsRegion  userIdentity.arn                                                       sourceIPAddress",
    "2026-11-19T10:20:14Z  ConverseStream   eu-west-1  arn:aws:sts::444455556666:assumed-role/ci-loadtest-runner/run-2291    192.0.2.10",
  ].join("\n"),
  calendarTitle: "Release tickets, NPC dialogue service, Quillfire Studios",
  calendar: [
    "ticket   state     window (UTC)                role                 source       Region     work",
    "QF-2288  Done      2026-11-18 10:00 to 11:00   ci-loadtest-runner   192.0.2.10   eu-west-1  Load test, NPC dialogue service",
    "QF-2290  Done      2026-11-17 09:00 to 12:00   proto-npc-svc        192.0.2.10   eu-west-1  Move the prototype from the user key to a role",
    "QF-2291  Approved  2026-11-19 10:00 to 11:00   ci-loadtest-runner   192.0.2.10   eu-west-1  Load test, NPC dialogue service",
    "QF-2293  Approved  2026-11-19 14:00 to 15:00   qa-perf-runner       192.0.2.10   eu-west-1  Soak test, NPC dialogue service",
  ].join("\n"),
  covering: ["QF-2291"],
  nearMisses: [
    { id: "QF-2288", say: "Same role, source and Region, but read the date of its window." },
    { id: "QF-2293", say: "Same day, but compare its role and its hours with the event." },
    { id: "QF-2290", say: "That ticket moved the prototype to a role. It does not plan a spike." },
  ],
  closest: "QF-2288",
  whyAnswer: "Its window does not include the event time",
  whyCoach: "QF-2288 matches role, source and Region. Read its date.",
  hint: "Role from the ARN, source, Region and hour. Read the date as well as the hours.",
  where: "userIdentity.arn, sourceIPAddress, awsRegion and eventTime, then each ticket row.",
  worked: "**QF-2291**: ci-loadtest-runner from 192.0.2.10 in eu-west-1, 19 November 10:00 to 11:00. QF-2288 is the same test yesterday; QF-2293 is another role this afternoon; QF-2290 is the role migration.",
  debrief: "Load tests repeat, so last run's ticket is always the near miss. Two days after a key leak, the spike rule is the only thing watching for the attacker's return: clear it only on the ticket whose day and hour hold the event.",
});

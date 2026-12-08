/**
 * ai-siem-source-integration, wave 2 signature (SIMILARITY.md section 5: "five feeds that must
 * join"). The learner runs the join by hand across three of Garrowby's feeds to tie a model call to
 * the people behind it, then writes the join specification for the detection rule. Applies aisiem-r2
 * (Making Records Meet: Keys, Names and Clocks).
 */
import type { MissionTask } from "../types";

const CLOUDTRAIL = [
  "AWSCloudTrail | where TimeGenerated between (datetime(2026-11-19 10:00) .. datetime(2026-11-19 10:20)) and EventName in (\"Converse\", \"ConverseStream\")",
  "",
  "TimeGenerated         EventName       EventTypeName    UserIdentityArn                                                                   SourceIpAddress",
  "2026-11-19 10:04:12   ConverseStream  AwsApiCall       arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
  "2026-11-19 10:04:29   ConverseStream  AwsServiceEvent  arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
  "2026-11-19 10:11:50   ConverseStream  AwsApiCall       arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
  "2026-11-19 10:12:07   ConverseStream  AwsServiceEvent  arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
  "2026-11-19 10:15:33   Converse        AwsApiCall       arn:aws:sts::111122223333:assumed-role/gm-podcast-transcriber/svc-transcriber     198.51.100.24",
  "2026-11-19 10:18:02   ConverseStream  AwsApiCall       arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
  "2026-11-19 10:18:19   ConverseStream  AwsServiceEvent  arn:aws:sts::111122223333:assumed-role/gm-newsroom-summariser/svc-summariser-prod  198.51.100.24",
].join("\n");

const INVOCATIONS = [
  "BedrockInvocation_CL | where timestamp between (datetime(2026-11-19 10:00) .. datetime(2026-11-19 10:20))",
  "",
  "timestamp              operation       identity.arn (role/session)                       requestMetadata.user              input (first 60 characters)",
  "2026-11-19T10:04:12Z   ConverseStream  gm-newsroom-summariser/svc-summariser-prod        A.Mensah@GarrowbyMedia.example    Summarize this match report in three lines for the sport...",
  "2026-11-19T10:11:50Z   ConverseStream  gm-newsroom-summariser/svc-summariser-prod        K.Lindqvist@GarrowbyMedia.example EMBARGOED UNTIL 12:00 UTC. Council budget: the city will cut...",
  "2026-11-19T10:15:33Z   Converse        gm-podcast-transcriber/svc-transcriber            (none)                            Transcribe episode 112 of The Long Read with speaker labels...",
  "2026-11-19T10:18:02Z   ConverseStream  gm-newsroom-summariser/svc-summariser-prod        R.Haldane@GarrowbyMedia.example   Shorten for the newsletter: EMBARGOED UNTIL 12:00 UTC. Council...",
].join("\n");

const COPILOT = [
  "CopilotActivity | where TimeGenerated between (datetime(2026-11-19 09:50) .. datetime(2026-11-19 10:20))",
  "",
  "TimeGenerated         ActorName                         SrcIpAddr       AppHost   Resources read",
  "2026-11-19 09:58:40   r.haldane@garrowbymedia.example   198.51.100.24   Outlook   (none)",
  "2026-11-19 10:09:15   k.lindqvist@garrowbymedia.example 198.51.100.24   Word      Council-Budget-EMBARGOED.docx",
  "2026-11-19 10:13:22   a.mensah@garrowbymedia.example    198.51.100.24   Teams     Match-Report-Final.docx",
].join("\n");

const ASK = [
  "From: Ines Carvalho, SOC Lead",
  "",
  "The council budget story was under embargo until 12:00. At 10:30 a rival site ran it. Legal asks two things:",
  "1. Who sent the embargoed text to a model between 10:00 and 10:20, and who had read the document in Copilot first.",
  "2. Whether we can catch this next time. Today I joined the feeds by hand. Write me the join so a rule can do it.",
].join("\n");

export const AISIEM_JOIN: MissionTask = {
  type: "mission",
  id: "aisiem-mx1",
  heading: "Five Feeds That Must Join",
  mentor: "Ines Carvalho, SOC Lead, Garrowby Media",
  story: "Thursday morning. An embargoed story has leaked, and legal wants names. The three tables below are the query results Ines saved; nothing joins them yet. You join them by hand first, then write the join down for the rule.",
  objective: "Tie the model calls to the people who made them, then write the join specification for the detection rule.",
  artifacts: [
    { id: "ask", title: "Ines's request", format: "text", body: ASK },
    { id: "ct", title: "AWSCloudTrail, Bedrock calls", format: "mono", body: CLOUDTRAIL },
    { id: "inv", title: "Bedrock invocation log (custom table)", format: "mono", body: INVOCATIONS },
    { id: "cop", title: "CopilotActivity", format: "mono", body: COPILOT },
  ],
  steps: [
    {
      kind: "fields",
      id: "join",
      xp: 30,
      prompt: "1. In AWSCloudTrail, count the summarizer role's model calls between 10:00 and 10:20, once per call.\n2. Join each call to its invocation log row by the workload and the time, and read requestMetadata.user.\n3. Shape the names, then join them to CopilotActivity: who read the embargoed document before sending it?",
      artifactIds: ["ask", "ct", "inv", "cop"],
      fields: [
        {
          id: "calls", label: "Model calls by gm-newsroom-summariser between 10:00 and 10:20", format: "int",
          accept: ["3"],
          coach: "A streaming call writes two CloudTrail events. Count only the event type that is the call itself.",
          traps: [{ value: "5", say: "Five is every summarizer row. Each streaming call also writes an AwsServiceEvent when the stream ends; count AwsApiCall only." }],
        },
        {
          id: "senders", label: "Every person who sent the embargoed text to a model", format: "set", item: "email",
          placeholder: "Email addresses, separated by commas",
          accept: ["k.lindqvist@garrowbymedia.example", "r.haldane@garrowbymedia.example"],
          coach: "Read the input column of the invocation log for the embargo line, then requestMetadata.user on those rows.",
          traps: [
            { value: "a.mensah@garrowbymedia.example", item: true, say: "Read that call's input: it is a match report, not the council story." },
          ],
        },
        {
          id: "reader", label: "The sender who had read the embargoed document in Copilot first", format: "email",
          accept: ["k.lindqvist@garrowbymedia.example"],
          coach: "Lower-case the requestMetadata.user values, then look for the same name in CopilotActivity with the embargoed file, earlier than the model call.",
          traps: [{ value: "r.haldane@garrowbymedia.example", say: "She sent the text too, but her Copilot row shows no resource read. Who opened Council-Budget-EMBARGOED.docx?" }],
        },
      ],
      hint: "Workload first (the role ARN and the second), then the person (requestMetadata.user), then the shaping (case) to reach CopilotActivity.",
      where: "EventTypeName in AWSCloudTrail; the input and requestMetadata.user columns in the invocation log; ActorName and Resources read in CopilotActivity.",
      worked: "Calls: **3** AwsApiCall rows for the summarizer (10:04:12, 10:11:50, 10:18:02); the AwsServiceEvent rows are stream completions. Joined on the role ARN and the time, the embargoed input appears at 10:11:50 (**K.Lindqvist**) and 10:18:02 (**R.Haldane**). Lower-cased, k.lindqvist matches the CopilotActivity row at 10:09:15 that read Council-Budget-EMBARGOED.docx: **k.lindqvist@garrowbymedia.example** read it first.",
      debrief: "Three feeds, three keys: the role ARN and the time join CloudTrail to the invocation log, requestMetadata.user carries the person (only because Garrowby's developers send it), and lower-casing joins that person to Copilot. The shared office address sits on every row, which is why it could confirm a match but never make one.",
    },
    {
      kind: "report",
      id: "spec",
      xp: 30,
      prompt: "Write the join for Ines's rule, one slot per hop. Name the fields on both sides.",
      slots: [
        {
          id: "hop1", label: "CloudTrail to the invocation log", maxWords: 50, placeholder: "Keys, the time window, which events count",
          checks: [
            { label: "Joins the role ARN on both sides", anyOf: ["identity.arn", "useridentityarn", "arn"] },
            { label: "Uses a time window, not an exact match", anyOf: ["window", "seconds", "within", "minute"] },
            { label: "Counts AwsApiCall only", anyOf: ["awsapicall"] },
          ],
        },
        {
          id: "hop2", label: "The invocation log to the person", maxWords: 50, placeholder: "The person key, the shaping, the other table's field",
          checks: [
            { label: "Uses requestMetadata.user", anyOf: ["requestmetadata"] },
            { label: "Lower-cases the names", anyOf: ["lower", "tolower", "case"] },
            { label: "Joins to ActorName", anyOf: ["actorname"] },
          ],
        },
        {
          id: "limits", label: "What the join cannot do", maxWords: 50, placeholder: "The shared address, a missing tag",
          checks: [
            { label: "The source address only confirms a match", anyOf: ["confirm", "shared", "everyone behind"] },
            { label: "A call without requestMetadata has no person", anyOf: ["without requestmetadata", "no requestmetadata", "missing", "not tagged", "no tag", "untagged", "(none)", "no user"] },
          ],
        },
      ],
      solution: {
        slots: {
          hop1: "Join AWSCloudTrail UserIdentityArn to identity.arn in the invocation log within a window of a few seconds, and count only EventTypeName AwsApiCall.",
          hop2: "Take requestMetadata.user, lower-case it, and join it to ActorName in CopilotActivity (also lower-cased).",
          limits: "The office address is shared, so it can only confirm a match. A call with no requestMetadata user, like the transcriber's, has no person key.",
        },
      },
      hint: "One hop per slot: which field on each side, and what has to happen to it first.",
      where: "Your three answers in step 1, and the key table and fine print in the reading.",
      worked: "Hop 1: UserIdentityArn to identity.arn, within a few seconds, AwsApiCall only.\nHop 2: requestMetadata.user, lower-cased, to ActorName (lower-cased).\nLimits: SourceIpAddress is shared office egress, so it only confirms; a call without requestMetadata (the transcriber) has no person.",
      debrief: "Writing the join down is what turns a morning of manual pivots into a rule: every hop names its key on both sides, the shaping it needs and the double count it must avoid. The limits slot matters as much as the hops: a rule that silently drops untagged calls should say so, so that someone asks the transcriber's developers to send a user tag.",
    },
  ],
};

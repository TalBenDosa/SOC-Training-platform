/**
 * llm-api-access-monitoring, wave 2 signature: reconcile ten minutes of Bedrock calls with the
 * gateway. The learner counts invocations once each, attributes the gateway's calls to applications,
 * finds the one call with no gateway row, and writes the escalation note. Applies llmapi-r2 (The
 * Gateway Record) and llmapi-r3 (Volume, Streaming and the Logging Switch).
 */
import type { MissionTask } from "../types";

const CLOUDTRAIL = [
  "AWSCloudTrail · Amazon Bedrock events · awsRegion eu-west-1 · 2026-11-06 14:00 to 14:10 UTC",
  "",
  "eventTime   eventName       eventType        userIdentity.arn                                                   sourceIPAddress  modelId",
  "14:01:03    Converse        AwsApiCall       arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:02:15    ConverseStream  AwsApiCall       arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:02:31    ConverseStream  AwsServiceEvent  arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:04:40    Converse        AwsApiCall       arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:06:09    InvokeModel     AwsApiCall       arn:aws:sts::480216593307:assumed-role/dev-poweruser/r.suarez        198.51.100.73    eu.anthropic.claude-haiku-4-5-20251001-v1:0",
  "14:07:22    Converse        AwsApiCall       arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:08:50    ConverseStream  AwsApiCall       arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
  "14:09:12    ConverseStream  AwsServiceEvent  arn:aws:sts::480216593307:assumed-role/svc-apim-gateway/apim-prod   10.30.1.10       eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
].join("\n");

const GATEWAY = [
  "ApiManagementGatewayLogs joined to ApiManagementGatewayLlmLog on CorrelationId · 2026-11-06 14:00 to 14:10 UTC",
  "",
  "TimeGenerated  ApimSubscriptionId  BackendUrl (host)                            ModelName                                       ResponseCode",
  "14:01:02       sub-visit-notes     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    200",
  "14:02:14       sub-triage-chat     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    200",
  "14:03:30       sub-triage-chat     brightwater-aoai.openai.azure.com            gpt-4o                                          200",
  "14:04:39       sub-triage-chat     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    200",
  "14:05:50       sub-visit-notes     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    429",
  "14:07:21       sub-visit-notes     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    200",
  "14:08:49       sub-triage-chat     Bedrock runtime, eu-west-1                   eu.anthropic.claude-sonnet-4-5-20250929-v1:0    200",
].join("\n");

export const LLMAPI_RECONCILE: MissionTask = {
  type: "mission",
  id: "llmapi-mx1",
  heading: "Reconcile Ten Minutes of Bedrock Calls",
  mentor: "Imani Okafor, Head of Platform Security, Brightwater",
  story: "The morning after the invocation logging was deleted, Imani wants proof that every Bedrock call still goes through the gateway. \"Take ten minutes from this afternoon,\" she says. \"Count each call once, put an application on every one, and tell me about any call that has no application.\"",
  objective: "Count the invocations, attribute the gateway's calls, find the call with no gateway row, and write the escalation note.",
  artifacts: [
    { id: "ct", title: "CloudTrail, Bedrock, 14:00 to 14:10", format: "mono", body: CLOUDTRAIL },
    { id: "gw", title: "Gateway rows, 14:00 to 14:10", format: "mono", body: GATEWAY },
  ],
  steps: [
    {
      kind: "fields",
      id: "reconcile",
      xp: 35,
      prompt: "1. Count the Bedrock invocations in CloudTrail, each call once.\n2. Pair each gateway call to Bedrock with its CloudTrail record by time, model and the gateway principal, and count the calls of sub-triage-chat that reached Bedrock.\n3. Find the CloudTrail call with no gateway row: its principal, source address and time.",
      artifactIds: ["ct", "gw"],
      fields: [
        {
          id: "calls", label: "Bedrock invocations in the ten minutes", format: "int", accept: ["6"],
          coach: "A streaming call writes two records with the same eventName. Count the eventType that is the call.",
          traps: [{ value: "8", say: "Two of the eight records are AwsServiceEvent stream completions, not calls." }],
        },
        {
          id: "triage", label: "Calls by sub-triage-chat that reached Bedrock", format: "int", accept: ["3"],
          coach: "Keep only gateway rows whose backend is the Bedrock runtime, then pair them with CloudTrail calls.",
          traps: [{ value: "4", say: "One sub-triage-chat row went to Azure OpenAI (gpt-4o), not to Bedrock." }],
        },
        {
          id: "who", label: "Principal of the call with no gateway row (role or session name)", format: "text",
          accept: ["dev-poweruser/r.suarez", "dev-poweruser", "r.suarez", "arn:aws:sts::480216593307:assumed-role/dev-poweruser/r.suarez"],
          coach: "Every call through the gateway carries svc-apim-gateway. Which CloudTrail call carries something else?",
        },
        {
          id: "ip", label: "Its source address", format: "ip", accept: ["198.51.100.73"],
          coach: "sourceIPAddress on the same record.",
        },
        {
          id: "time", label: "Its time (UTC)", format: "utc", accept: ["14:06:09"], tolerance: 0,
          coach: "eventTime on the same record.",
          traps: [{ value: "14:05:50", say: "That is a gateway row for sub-visit-notes that was refused with 429: it never reached Bedrock, so it has no CloudTrail call to pair with." }],
        },
      ],
      hint: "AwsApiCall only. Then pair each Bedrock-bound gateway row with a gateway-principal call a second later.",
      where: "eventType and userIdentity.arn in CloudTrail; the backend host, ApimSubscriptionId and ResponseCode at the gateway.",
      worked: "**6** calls (the two AwsServiceEvent rows are stream completions). The 429 at 14:05:50 never reached Bedrock; the Azure OpenAI row is not Bedrock. Five gateway calls pair with the five svc-apim-gateway calls a second later: sub-visit-notes 2, sub-triage-chat **3**. The sixth call, InvokeModel at **14:06:09** from **198.51.100.73**, is **dev-poweruser/r.suarez**, with no gateway row and another model.",
      debrief: "Reconciling two halves of a story is a count, a pairing and a remainder. The remainder is the finding: a call nobody limited and no application owns, from the same role and address that deleted the invocation logging the night before.",
    },
    {
      kind: "report",
      id: "escalate",
      xp: 25,
      prompt: "Write the escalation note to Imani. Two slots.",
      slots: [
        {
          id: "facts", label: "The call", maxWords: 50, placeholder: "Who, from where, when, which model, and the missing gateway row",
          checks: [
            { label: "Names the role or session", anyOf: ["dev-poweruser", "r.suarez", "suarez"] },
            { label: "Gives the source address", anyOf: ["198.51.100.73"] },
            { label: "Says there is no gateway row", anyOf: ["no gateway", "not through the gateway", "bypass", "outside the gateway", "skipped the gateway", "no matching"] },
          ],
        },
        {
          id: "why", label: "Why it is escalated", maxWords: 50, placeholder: "The link to last night, and what you ask for",
          checks: [
            { label: "Links it to the deleted invocation logging", anyOf: ["logging", "deleteModelInvocation", "last night", "22:47", "5 november"] },
            { label: "Asks for an owner or a change ticket, or to contain the role", anyOf: ["ticket", "owner", "change", "revoke", "disable", "contain"] },
          ],
          forbidden: [
            { pattern: "re:\\bbenign\\b", say: "Nothing in front of you authorizes this call, and the same principal switched off the prompt log last night." },
          ],
        },
      ],
      solution: {
        slots: {
          facts: "At 14:06:09 UTC on 6 November dev-poweruser/r.suarez called InvokeModel (a Haiku model) from 198.51.100.73. There is no gateway row for it: it bypassed the gateway.",
          why: "The same role and address deleted the invocation logging at 22:47 last night. Please find the owner or a change ticket, and consider revoking the role sessions until then.",
        },
      },
      hint: "The call in one sentence; then why it cannot wait.",
      where: "Your step 1 answers, and the invocation logging delete from the triage before this task.",
      worked: "The call: 14:06:09, dev-poweruser/r.suarez, 198.51.100.73, InvokeModel on a Haiku model, no gateway row.\nWhy: same principal and address deleted the invocation logging at 22:47 last night; find an owner or ticket, revoke the sessions meanwhile.",
      debrief: "On its own a direct call can be an approved test. Next to a deleted prompt log from the same role and address, it is a pattern: the content record was switched off, then the model was called where no gateway records the application. That is why the note links the two events.",
    },
  ],
};

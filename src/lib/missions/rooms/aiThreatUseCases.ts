/**
 * ai-threat-use-cases, wave 2 signature: write the use-case card for "a stolen key calls GridAssist's
 * model". The learner takes the threat, the data source, the record detail and the allow-list from
 * Vantor's own artifacts, then writes the card slot by slot. Applies aiuc-r2 (Inventory, Priority and
 * the Coverage Matrix) and aiuc-r3 (The Card, the Lifecycle and the First Alerts).
 */
import type { MissionTask } from "../types";

const INVENTORY = [
  "Vantor AI asset inventory, row GridAssist (owner: Pieter Vos, Grid Operations Applications)",
  "",
  "purpose          summarizes outage reports for the control room",
  "model call       Amazon Bedrock Converse, model eu.anthropic.claude-haiku-4-5-20251001-v1:0, Region eu-west-1",
  "caller identity  role vantor-gridassist-app (session gridassist-prod), account 381492765023",
  "network          app servers in 10.40.12.0/24, internet egress 203.0.113.60",
  "volume           about 2,000 Converse calls per working day, 07:00 to 19:00 UTC",
  "other callers    none: no person or key is meant to call this model in this account",
  "telemetry today  CloudTrail management events: yes · Bedrock model invocation logging: no (disabled)",
  "change calendar  ServiceNow, group Grid Operations Applications",
].join("\n");

const ATLAS = [
  "Candidate techniques for the card (from Kasia's threat list)",
  "AML.T0012 Valid Accounts            adversary uses valid credentials, such as a stolen key, to reach AI services",
  "AML.T0034 Cost Harvesting           adversary aims to cause financial harm to the victim by running up costs",
  "AML.T0051 LLM Prompt Injection      adversary crafts input that makes the model follow attacker instructions",
  "AML.T0085 Data from AI Services     adversary collects data through an AI service the victim uses",
].join("\n");

export const AIUC_CARD: MissionTask = {
  type: "mission",
  id: "aiuc-mx1",
  heading: "Write the Card for a Stolen GridAssist Key",
  mentor: "Kasia Lindqvist, Detection Engineer, Vantor Energy",
  story: "The board's roadmap needs its first real card. Kasia gives you the GridAssist inventory row and the candidate techniques. \"Pick the threat from the entry, not the name,\" she says. \"Then write it so the night shift can run it, test it and answer it.\"",
  objective: "Choose the threat, the data source, the record detail and the allow-list, then write the use-case card.",
  artifacts: [
    { id: "inv", title: "Inventory row: GridAssist", format: "mono", body: INVENTORY },
    { id: "atlas", title: "Candidate ATLAS techniques", format: "mono", body: ATLAS },
  ],
  steps: [
    {
      kind: "fields",
      id: "links",
      xp: 30,
      prompt: "1. Pick the ATLAS technique for someone using a stolen key to call GridAssist's model for their own purposes.\n2. Pick the data source that is collected today and names the caller.\n3. Name the event type the logic must keep, and the one identity the allow-list contains.",
      artifactIds: ["inv", "atlas"],
      fields: [
        {
          id: "atlas", label: "ATLAS technique ID", format: "choice", options: ["AML.T0012", "AML.T0034", "AML.T0051", "AML.T0085"], accept: ["AML.T0012"],
          coach: "Read what each entry says the adversary aims at. The attacker here uses the key for their own work.",
          traps: [{ value: "AML.T0034", say: "Cost harvesting aims at financial harm to the victim. Using a stolen key to run your own workloads is valid accounts (with ATT&CK T1496.004 for the hijacking)." }],
        },
        {
          id: "source", label: "Data source for the logic", format: "choice",
          options: ["CloudTrail management events", "CloudTrail data events", "Bedrock model invocation logs", "CopilotInteraction records"],
          accept: ["CloudTrail management events"],
          coach: "Which source is collected today and names who called the model?",
        },
        {
          id: "etype", label: "eventType value the logic keeps", format: "choice", options: ["AwsApiCall", "AwsServiceEvent", "AwsConsoleAction", "AwsCloudTrailInsight"], accept: ["AwsApiCall"],
          coach: "A streaming call writes a second event with the same eventName. Count the call, not the completion.",
          traps: [{ value: "AwsServiceEvent", say: "That is the stream-completion event; counting it doubles every streaming call." }],
        },
        {
          id: "allow", label: "The only identity allowed to call this model", format: "text", accept: ["vantor-gridassist-app", "arn:aws:iam::381492765023:role/vantor-gridassist-app"],
          coach: "The inventory row names the caller identity.",
        },
      ],
      hint: "Threat from the entry's wording, source from the telemetry line, the record detail from the reading, the allow-list from the inventory row.",
      where: "The ATLAS descriptions, the telemetry and caller identity lines of the inventory row, and the reading on streaming calls.",
      worked: "**AML.T0012** Valid Accounts (with ATT&CK T1496.004), on **CloudTrail management events** (collected today; invocation logging is off), keeping **AwsApiCall** only, with the allow-list **vantor-gridassist-app** from 203.0.113.60.",
      debrief: "Each link of the card comes from an artifact, not from memory: the threat from what the entry says the adversary aims at, the source from what is collected today, the record detail from how the record is written, and the allow-list from the inventory row.",
    },
    {
      kind: "report",
      id: "card",
      xp: 40,
      prompt: "Write the card. One slot per section; name the fields.",
      slots: [
        {
          id: "logic", label: "Logic (in words, with field names)", maxWords: 60, placeholder: "Which events, which fields, which condition",
          checks: [
            { label: "Bedrock model calls (eventSource or eventName)", anyOf: ["bedrock", "converse", "invokemodel"] },
            { label: "Keeps eventType AwsApiCall", anyOf: ["awsapicall"] },
            { label: "Alerts on any identity other than the app role", anyOf: ["vantor-gridassist-app", "useridentity", "arn"] },
          ],
          forbidden: [
            { pattern: "re:\\b(from|on|in|uses?|using|query|search(es)?) (the )?(bedrock )?(model )?invocation log", say: "Invocation logging is disabled at Vantor. A card cannot run on a source that is not collected; that is a separate logging request." },
          ],
        },
        {
          id: "benign", label: "Known benign activity and tuning", maxWords: 40, placeholder: "What will fire that is authorized, and how you check it",
          checks: [
            { label: "Names a validation test or a ticketed change", anyOf: ["validation", "test", "change", "ticket"] },
            { label: "Checks the change calendar or asks the owner", anyOf: ["calendar", "servicenow", "owner", "pieter", "vos"] },
          ],
        },
        {
          id: "validate", label: "Validation", maxWords: 40, placeholder: "How you make it fire once on purpose",
          checks: [
            { label: "Makes a test call with another identity", anyOf: ["test", "another role", "other role", "test key", "test identity", "red team", "purple team"] },
          ],
        },
        {
          id: "response", label: "Response and owner", maxWords: 50, placeholder: "First actions, who owns the system",
          checks: [
            { label: "Disables or deactivates the key or role session", anyOf: ["deactivat", "disable", "revoke", "rotate"] },
            { label: "Names the owner", anyOf: ["pieter", "vos", "grid operations applications"] },
          ],
        },
      ],
      solution: {
        slots: {
          logic: "CloudTrail Bedrock events with eventName Converse or InvokeModel, eventType AwsApiCall only, where userIdentity.arn is not the vantor-gridassist-app role or sourceIPAddress is not 203.0.113.60.",
          benign: "Validation tests and ticketed changes. Check the ServiceNow change calendar for Grid Operations Applications and ask the owner before closing.",
          validate: "Each quarter, make one test call to the model with another role from a test account and confirm the alert fires.",
          response: "Deactivate the access key or revoke the role sessions, check what was called, and inform the owner Pieter Vos in Grid Operations Applications.",
        },
      },
      hint: "Logic with field names, the benign cases and how to check them, one deliberate firing, and who acts.",
      where: "Your step 1 answers, the inventory row, and the card fields in the reading.",
      worked: "Logic: Bedrock Converse or InvokeModel, eventType AwsApiCall, userIdentity.arn not vantor-gridassist-app (or source not 203.0.113.60).\nBenign: validation tests and ticketed changes; check the change calendar and the owner.\nValidation: one test call from another role, confirm the alert.\nResponse: deactivate the key or revoke sessions; owner Pieter Vos.",
      debrief: "A card is a contract between the detection engineer and the night shift: logic that names its fields, the activity that will fire and is fine, a way to prove it still works, and who acts. The forbidden slot is deliberate: a card built on a source that is switched off is a logging request in disguise.",
    },
  ],
};

/**
 * ai-detection-rules, wave 2 signature: write and test Pellham's first Bedrock rule (invocation
 * logging deleted or replaced) on a bench of CloudTrail records, then write the rule's sign-off.
 * Applies airule-r1 (One Record, One Rule) and airule-r3 (Order, Tests and the Rule That Never Fires).
 *
 * The bench is a SIEM export of Bedrock management events from Pellham's production account
 * (444455556666), one record per row, in CloudTrail's own field names. The export holds Bedrock
 * records only, so eventSource is not among the exported columns. The hidden set is server-only and
 * punishes the two lazy exclusions: a filter on the pipeline role alone (a stolen pipeline session
 * from outside the build runners) and a filter on the runner network alone (a person's role making
 * the Put call from inside it).
 */
import type { MissionEvent, MissionTask } from "../types";

const ACCT = "444455556666";
const PIPE_ROLE = `arn:aws:iam::${ACCT}:role/pel-iac-deploy`;
const CLI = "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0-1056-aws";
const TF = "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 terraform-provider-aws/5.76.0";
const SDK = "Boto3/1.35.54 md/Botocore#1.35.54 ua/2.0 os/linux#5.15.0-1056-aws lang#python#3.11.10";

interface R {
  time: string; name: string; role?: string; session?: string; user?: string;
  ip: string; agent: string; error?: string;
}

/** One CloudTrail management record for Bedrock, flattened the way the SIEM exports it. */
function ct(id: string, label: "bad" | "good", r: R, note?: string): MissionEvent {
  const assumed = !!r.role;
  return {
    id, label, note,
    fields: {
      eventTime: `2026-11-${r.time}Z`,
      eventName: r.name,
      eventType: "AwsApiCall",
      awsRegion: "eu-west-2",
      "userIdentity.type": assumed ? "AssumedRole" : "IAMUser",
      "userIdentity.arn": assumed
        ? `arn:aws:sts::${ACCT}:assumed-role/${r.role}/${r.session}`
        : `arn:aws:iam::${ACCT}:user/${r.user}`,
      "userIdentity.sessionContext.sessionIssuer.arn": assumed ? `arn:aws:iam::${ACCT}:role/${r.role}` : null,
      sourceIPAddress: r.ip,
      userAgent: r.agent,
      errorCode: r.error ?? null,
      readOnly: r.name.startsWith("Get") || r.name.startsWith("List") ? "true" : "false",
      recipientAccountId: ACCT,
    },
  };
}

const VISIBLE: MissionEvent[] = [
  ct("put-pipeline-4471", "good", { time: "10T09:12:04", name: "PutModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "pipeline-run-4471", ip: "10.60.8.14", agent: TF }),
  ct("get-admin", "good", { time: "10T09:40:51", name: "GetModelInvocationLoggingConfiguration", role: "pel-cloud-admin", session: "h.osei", ip: "10.20.4.31", agent: CLI }),
  ct("invoke-admissions", "good", { time: "11T08:02:17", name: "InvokeModel", role: "pel-admissions-app", session: "admissions-prod", ip: "10.60.12.40", agent: SDK }),
  ct("list-models", "good", { time: "11T13:25:09", name: "ListFoundationModels", role: "pel-research-admin", session: "s.okafor", ip: "10.20.4.57", agent: CLI }),
  ct("delete-research", "bad", { time: "12T22:47:33", name: "DeleteModelInvocationLoggingConfiguration", role: "pel-research-admin", session: "s.okafor", ip: "203.0.113.41", agent: CLI }),
  ct("put-pipeline-4502", "good", { time: "13T14:30:42", name: "PutModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "pipeline-run-4502", ip: "10.60.8.11", agent: TF }),
  ct("put-user-vance", "bad", { time: "14T01:05:12", name: "PutModelInvocationLoggingConfiguration", user: "r.vance", ip: "203.0.113.41", agent: CLI }),
  ct("delete-pipeline", "bad", { time: "15T03:18:56", name: "DeleteModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "pipeline-run-4519", ip: "10.60.8.14", agent: TF }),
  ct("get-pipeline", "good", { time: "15T09:01:44", name: "GetModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "pipeline-run-4520", ip: "10.60.8.11", agent: TF }),
];

const HIDDEN: MissionEvent[] = [
  ct("h-put-pipeline-outside", "bad", { time: "16T02:14:08", name: "PutModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "j.marsh", ip: "198.51.100.23", agent: CLI },
    "The pipeline role making the Put call from an address outside the build runners: a filter on the role alone hides it."),
  ct("h-put-research-inside", "bad", { time: "16T11:52:40", name: "PutModelInvocationLoggingConfiguration", role: "pel-research-admin", session: "t.brennan", ip: "10.60.8.20", agent: CLI },
    "A person's role making the Put call from a machine inside the runner network: a filter on the network alone hides it."),
  ct("h-delete-denied", "bad", { time: "17T04:33:19", name: "DeleteModelInvocationLoggingConfiguration", user: "svc-reporting", ip: "203.0.113.88", agent: CLI, error: "AccessDeniedException" },
    "A denied Delete attempt is still an attempt to remove the record of prompts, and the rule must show it."),
  ct("h-put-pipeline-4533", "good", { time: "17T10:06:27", name: "PutModelInvocationLoggingConfiguration", role: "pel-iac-deploy", session: "pipeline-run-4533", ip: "10.60.8.22", agent: TF },
    "A normal pipeline deploy from a build runner."),
  ct("h-get-research", "good", { time: "17T15:44:02", name: "GetModelInvocationLoggingConfiguration", role: "pel-research-admin", session: "s.okafor", ip: "10.20.4.57", agent: CLI },
    "Reading the configuration changes nothing."),
  ct("h-invoke-pipeline", "good", { time: "18T09:20:11", name: "InvokeModel", role: "pel-iac-deploy", session: "pipeline-run-4540", ip: "10.60.8.14", agent: SDK },
    "The pipeline's smoke test calls a model after a deploy."),
];

const STARTER = `title: Bedrock Model Invocation Logging Deleted or Replaced
id: 3f6b1d2e-8c47-4a90-b5e3-7d1c9a2f6e14
status: test
description: Write the description.
author: Pellham SOC Detection Engineering
date: 2026-11-18
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventName: ''
    condition: selection
level: high
`;

const SOLUTION = `title: Bedrock Model Invocation Logging Deleted or Replaced
id: 3f6b1d2e-8c47-4a90-b5e3-7d1c9a2f6e14
status: test
description: The Bedrock model invocation logging configuration was deleted or replaced. Only the deployment pipeline's Put call from the build runners is accepted.
author: Pellham SOC Detection Engineering
date: 2026-11-18
tags:
    - attack.defense-impairment
    - attack.t1685.002
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventName:
            - DeleteModelInvocationLoggingConfiguration
            - PutModelInvocationLoggingConfiguration
    filter_pipeline:
        eventName: PutModelInvocationLoggingConfiguration
        userIdentity.sessionContext.sessionIssuer.arn: '${PIPE_ROLE}'
        sourceIPAddress|cidr: 10.60.8.0/24
    condition: selection and not filter_pipeline
falsepositives:
    - A pipeline Put call from a build runner, which the filter accepts
level: high
`;

export const AIRULE_BENCH: MissionTask = {
  type: "mission",
  id: "airule-mx1",
  heading: "Write the Logging Rule and Test It",
  mentor: "Ngozi Adeyemi, Detection Engineer, Pellham University",
  story: "Ngozi has exported a week of Bedrock management events from the production account and labeled each one: the records the rule must catch and the records it must leave alone. \"The deployment pipeline is the only thing allowed to change the logging configuration, and only with the Put call from the build runners in 10.60.8.0/24. Everything else that deletes or replaces it, I want to hear about. Test it on the bench before it goes near the SIEM.\"",
  objective: "Write the Sigma rule, run it on the labeled bench until it is clean, then write the sign-off note.",
  events: VISIBLE,
  steps: [
    {
      kind: "rule", id: "rule", xp: 60, language: "sigma", fpBudget: 0,
      prompt: "1. Read the bench: every row is one CloudTrail record, labeled malicious or clean.\n2. Complete the starter rule: a selection on the two logging calls, and a filter for the pipeline's accepted change.\n3. Run it. **Every malicious record must match, here and in a hidden set of more records from the same account, and no clean record may match.**\n\nThe export holds Bedrock records only, so select on eventName. Field names are CloudTrail's own, for example `userIdentity.sessionContext.sessionIssuer.arn`.",
      starter: STARTER,
      hidden: { events: HIDDEN },
      hint: "Start with the selection: eventName given the Delete call and the Put call as a list. Then describe the one accepted change in a filter block: the call, the role that issued the session and the network it came from, all in one block so all three must be true.",
      where: "The role that issued an assumed-role session is in `userIdentity.sessionContext.sessionIssuer.arn` (the `arn:aws:iam::...:role/` form). The runner network is matched with `sourceIPAddress|cidr: 10.60.8.0/24`. The condition is `selection and not filter_pipeline`.",
      worked: "```yaml\n" + SOLUTION + "```\nThe selection holds both calls, because deleting the configuration stops the record of prompts and replacing it can send the record somewhere else. The filter holds three facts in one block, so all of them must be true: the Put call, the pipeline role and a build runner address. The pipeline's own Delete still fires, a pipeline session from outside the runners still fires, and a person's role inside the runner network still fires. Get and List calls only read the configuration, and InvokeModel is ordinary use, so none of them is in the selection.",
      debrief: "A rule is only as good as its test set. The pipeline's Put calls were the only clean records the selection could hit, and the exclusion describes that activity completely, not just the role or just the network. Each lazy filter was beaten by one hidden record.",
      solution: { source: SOLUTION },
    },
    {
      kind: "report", id: "signoff", xp: 30,
      prompt: "Write the sign-off note the on-call analyst reads the first time the rule fires. One slot per part; the checklist reads for facts, not length.",
      slots: [
        {
          id: "catches", label: "What the rule catches", maxWords: 50, placeholder: "Which calls, and why each one matters.",
          checks: [
            { label: "the Delete call (logging removed)", anyOf: ["delete", "remov", "switch off", "turned off", "disable"] },
            { label: "the Put call (logging replaced or redirected)", anyOf: ["put", "replac", "redirect", "chang"] },
          ],
        },
        {
          id: "exclusion", label: "The exclusion and why it is safe", maxWords: 60, placeholder: "What it accepts, and the three facts it needs together.",
          checks: [
            { label: "the pipeline role pel-iac-deploy", anyOf: ["pel-iac-deploy", "pipeline"] },
            { label: "only the Put call", anyOf: ["put", "only the put", "not the delete"] },
            { label: "only from the build runners (10.60.8.0/24)", anyOf: ["10.60.8", "runner", "build"] },
          ],
          forbidden: [{ pattern: "re:(exclude[sd]?|filter(s|ed)?) (the |all )?delete|delete (calls? )?(is|are) (also )?(excluded|filtered)", say: "The Delete call is never excluded: the pipeline has never needed it, so any Delete must fire." }],
        },
        {
          id: "fires", label: "What to check first when it fires", maxWords: 60, placeholder: "Who, from where, and what record shows it was planned.",
          checks: [
            { label: "who made the call (userIdentity.arn or the session)", anyOf: ["arn", "who", "identity", "session", "caller"] },
            { label: "from which address (sourceIPAddress)", anyOf: ["sourceipaddress", "address", "source ip", "re:\\bip\\b", "where from", "from where"] },
            { label: "a change ticket or pipeline run at that time", anyOf: ["ticket", "change", "pipeline run", "deploy"] },
          ],
        },
        {
          id: "attack", label: "ATT&CK technique", maxWords: 25, placeholder: "The technique ID and its name.",
          checks: [{ label: "T1685.002 (Disable or Modify Tools: Disable or Modify Cloud Log)", anyOf: ["t1685.002", "re:t1685\\b.*cloud log"] }],
        },
      ],
      hint: "Reuse what you just built: the two calls, the three facts in the filter, then the questions from the reading for the first minutes after an alert.",
      where: "Removing or redirecting cloud logging is the cloud-log sub-technique under Defense Impairment (ATT&CK v19).",
      worked: "Catches: a Delete of the Bedrock invocation logging configuration, which stops the record of prompts, and a Put that replaces it, which can redirect the record. Exclusion: only the Put call by the pel-iac-deploy role from the build runners in 10.60.8.0/24; the Delete is never excluded, and a pipeline session from anywhere else still fires. When it fires: check userIdentity.arn and sourceIPAddress, then look for a change ticket or pipeline run at that time. ATT&CK: T1685.002, Disable or Modify Tools: Disable or Modify Cloud Log.",
      debrief: "A sign-off note lets the night shift act on the alert without reading the YAML: what fires, what was accepted on purpose, and the first two questions to answer.",
      solution: {
        slots: {
          catches: "A Delete of the invocation logging configuration, which stops the record of prompts, and a Put that replaces it and can redirect it.",
          exclusion: "Only the Put call by pel-iac-deploy from the build runners in 10.60.8.0/24. The Delete is never excluded.",
          fires: "Check userIdentity.arn and sourceIPAddress, then look for a change ticket or pipeline run at that time.",
          attack: "T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log",
        },
      },
    },
  ],
};

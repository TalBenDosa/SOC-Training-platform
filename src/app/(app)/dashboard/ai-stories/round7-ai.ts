/**
 * AI round 7: attacks on the AI services a company runs in its cloud, for Team Training (briefs, kill chains and
 * evidence ledgers in docs/team-stories/round7-ai/).
 *
 *  family ai-model-api-abuse  unauthorised use of a paid model endpoint with a credential that is not a person.
 *       Two Team Training variants, one per cloud (the single-player pool already has this technique on both:
 *       ai-llmjacking-bedrock and ai-aoai-key-capacity-abuse).
 *       - team  ai-bedrock-api-key-outside-use   a long-term Amazon Bedrock API key (an IAM user named
 *               BedrockAPIKey-xxxx, calls marked callWithBearerToken) created for a proof of concept is used from
 *               outside: model listing, the logging configuration read, two denied calls, then streaming from a
 *               larger model until the quota throttles.
 *       - team  ai-aoai-pilot-key-night-use      the key of a forgotten pilot Azure OpenAI account is used at night
 *               from outside addresses: calls with no identity, a masked caller in the resource log and the full
 *               address only in the Defender for Cloud alerts.
 *
 * Effects only: operation names, callers, addresses, sizes and results. No prompt text and no key value appears.
 * Amazon Bedrock model invocation logs are not used (no native module): InvokeModel and
 * InvokeModelWithResponseStream are CloudTrail management events, which carry every pivot these stories need.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { cloudTrailEvent, guardDutyFinding, type CloudTrailOpts } from "@/lib/sim/emitters/cloudtrail";
import { azureActivity, azureOpenAiRequest, defenderAiAlert, type AzureAiResource, type GeoLite } from "@/lib/sim/emitters/azureAi";
import type { AiStoryDef } from "./wave2";
import { CX, DEV, OFFICE_EGRESS, SUB, authoredFor, benign, sentinel, ticket, withIncident } from "./wave4-shared";

const ACCT = "418772153604";
const AWS_SHOPS = ["rocketstack", "globallogis", "quantumbank"];
const AZURE_SHOPS = ["nexacorp", "medcore"];
const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();
const UA_CONSOLE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

type Extra = Record<string, string | number | boolean>;
/** A CloudTrail record of the story. `person` names the human behind an Identity Center session (re-homed per session). */
function ct(o: Omit<CloudTrailOpts, "companyId"> & { person?: string }): TelemetryEvent {
  const { person, ...rest } = o;
  const e = cloudTrailEvent({ companyId: CX, accountId: ACCT, ...rest });
  return person ? { ...e, user_email: person } : e;
}
const req = (o: Record<string, string | number>): Extra => Object.fromEntries(Object.entries(o).map(([k, v]) => [`aws.cloudtrail.requestParameters.${k}`, v]));

// ══════════════════════════════════════════════════════════════════════════════
// family ai-model-api-abuse, AWS: a long-term Amazon Bedrock API key used from outside
// ══════════════════════════════════════════════════════════════════════════════
function bedrockApiKeyOutsideUse(): TelemetryEvent[] {
  const T = at("2026-11-23T01:40:00Z");
  const keyUser = "BedrockAPIKey-k7qd";
  const keyArn = `arn:aws:iam::${ACCT}:user/${keyUser}`;
  const role = "AWSReservedSSO_MLPlatformEngineer_5d1c83a7e20f4b96";
  const atk = "198.51.100.207", atk2 = "203.0.113.219";
  const HAIKU = "anthropic.claude-3-haiku-20240307-v1:0";
  const SONNET = "anthropic.claude-3-sonnet-20240229-v1:0";
  const OPUS = "anthropic.claude-3-opus-20240229-v1:0";
  const UA_POC = "Boto3/1.40.12 md/Botocore#1.40.12 ua/2.1 os/linux#6.8.0 md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard Botocore/1.40.12";
  const UA_OUT = "python-urllib3/2.0.7";
  /** The engineer's Identity Center session that created the key, three weeks earlier, from the office. */
  const eng = (o: Pick<CloudTrailOpts, "id" | "ts" | "eventName" | "description"> & { extra: Extra }) => ct({
    ...o, eventSource: "iam.amazonaws.com", srcIp: OFFICE_EGRESS, userAgent: UA_CONSOLE, actorType: "AssumedRole", actorName: role, sessionIssuerName: role,
    accessKeyId: "ASIAT4MLPE7QKEXAMPLE", person: DEV.user, arn: `arn:aws:sts::${ACCT}:assumed-role/${role}/${DEV.user}`, severity: "low",
    extra: { "aws.cloudtrail.userIdentity.sessionContext.sessionIssuer.arn": `arn:aws:iam::${ACCT}:role/aws-reserved/sso.amazonaws.com/${role}`, ...o.extra },
  });
  /** A Bedrock call made with the API key: the IAM user behind the key, and the bearer-token marker. */
  const key = (o: Pick<CloudTrailOpts, "id" | "ts" | "eventName" | "srcIp" | "description"> & Partial<Pick<CloudTrailOpts, "userAgent" | "readOnly" | "outcome" | "errorCode" | "severity" | "mitre" | "tactic">> & { model?: string; errorMessage?: string }) => {
    const { model, errorMessage, ...rest } = o;
    return ct({
      userAgent: UA_OUT, severity: "medium", ...rest, eventSource: "bedrock.amazonaws.com", actorType: "IAMUser", actorName: keyUser, arn: keyArn,
      extra: { "aws.cloudtrail.additionalEventData.callWithBearerToken": true,
        ...(model ? req({ modelId: model }) : {}), ...(errorMessage ? { "aws.cloudtrail.errorMessage": errorMessage } : {}) },
    });
  };
  return withIncident([
    benign(eng({ id: "r7ba01", ts: T(-27_420), eventName: "CreateUser", extra: req({ userName: keyUser }),
      description: `CloudTrail CreateUser: the IAM user ${keyUser} created by the MLPlatformEngineer Identity Center session of ${DEV.user} from the office address, in the console.` }),
      "Generating a long-term Bedrock API key in the console creates this IAM user. The engineer did it from the office for the claims summary proof of concept, which has its own change record."),
    benign(eng({ id: "r7ba02", ts: T(-27_419.6), eventName: "AttachUserPolicy", extra: req({ userName: keyUser, policyArn: "arn:aws:iam::aws:policy/AmazonBedrockLimitedAccess" }),
      description: `CloudTrail AttachUserPolicy: the managed policy AmazonBedrockLimitedAccess attached to ${keyUser} by the same session.` }),
      "The policy the console attaches to the user behind a long-term Bedrock API key, in the same minute as the user's creation."),
    benign(eng({ id: "r7ba03", ts: T(-27_419.2), eventName: "CreateServiceSpecificCredential", extra: req({ userName: keyUser, serviceName: "bedrock.amazonaws.com", credentialAgeDays: 30 }),
      description: `CloudTrail CreateServiceSpecificCredential for ${keyUser}, service bedrock.amazonaws.com, valid 30 days, by the same session from the office.` }),
      "The key itself: a 30-day credential for the claims summary proof of concept, created by its owner from the office."),
    benign(ticket({ id: "r7ba04", ts: T(-27_400), table: "change_request", number: "CHG0081172", state: "Closed", caller: DEV.user, severity: "informational",
      shortDescription: "Claims summary proof of concept: Bedrock API key for the demo service, 30 days",
      extra: { "servicenow.category": "Application", "servicenow.risk": "Low", "servicenow.approved_by": "Change Advisory Board",
        "servicenow.work_notes": `Long-term Bedrock API key (IAM user ${keyUser}) for the claims summary demo service. Model ${HAIKU}. The service runs in the office lab.` },
      description: `ServiceNow change CHG0081172 (Closed): a 30-day Bedrock API key, IAM user ${keyUser}, for the claims summary demo service in the office lab, model ${HAIKU}.` }),
      "The approved change behind the key: it names the IAM user, the model and where the service runs."),
    benign(key({ id: "r7ba05", ts: T(-2_610), eventName: "InvokeModelWithResponseStream", srcIp: OFFICE_EGRESS, userAgent: UA_POC, model: HAIKU, severity: "informational",
      description: `CloudTrail InvokeModelWithResponseStream by ${keyUser} from the office address with the API key (callWithBearerToken), model ${HAIKU}, Boto3.` }),
      "The demo service itself: the office address, the model the change names and the service's own client, on a working afternoon."),

    key({ id: "r7ba06", ts: T(0), eventName: "ListFoundationModels", srcIp: atk, readOnly: true, mitre: "T1078.004", tactic: "Initial Access",
      description: `CloudTrail ListFoundationModels by ${keyUser} from ${atk} with the API key (callWithBearerToken), user agent python-urllib3. Every earlier call of this user came from the office address.` }),
    key({ id: "r7ba07", ts: T(0.4), eventName: "GetModelInvocationLoggingConfiguration", srcIp: atk, readOnly: true, severity: "medium", mitre: "T1526", tactic: "Discovery",
      description: `CloudTrail GetModelInvocationLoggingConfiguration by ${keyUser} from ${atk}: the caller read whether model invocations are logged.` }),
    key({ id: "r7ba08", ts: T(1.1), eventName: "DeleteModelInvocationLoggingConfiguration", srcIp: atk, outcome: "failure", errorCode: "AccessDenied", severity: "high", mitre: "T1685.002", tactic: "Defense Impairment",
      description: `CloudTrail DeleteModelInvocationLoggingConfiguration by ${keyUser} from ${atk} failed with AccessDenied.` }),
    key({ id: "r7ba09", ts: T(1.9), eventName: "InvokeModel", srcIp: atk, model: OPUS, outcome: "failure", errorCode: "AccessDenied", errorMessage: "You don't have access to the model with the specified model ID.", severity: "low", mitre: "T1526", tactic: "Discovery",
      description: `CloudTrail InvokeModel on ${OPUS} by ${keyUser} from ${atk} failed with AccessDenied: the account has no access to that model.` }),
    key({ id: "r7ba10", ts: T(2.6), eventName: "InvokeModelWithResponseStream", srcIp: atk, model: SONNET, severity: "medium", mitre: "T1496.004", tactic: "Impact",
      description: `CloudTrail InvokeModelWithResponseStream on ${SONNET} by ${keyUser} from ${atk}: a model the demo service has never called.` }),
    key({ id: "r7ba11", ts: T(47), eventName: "InvokeModelWithResponseStream", srcIp: atk2, model: SONNET, severity: "medium", mitre: "T1496.004", tactic: "Impact",
      description: `CloudTrail InvokeModelWithResponseStream on ${SONNET} by ${keyUser} from a second outside address, ${atk2}, same user agent.` }),
    { ...guardDutyFinding({ companyId: CX, accountId: ACCT, id: "r7ba12", ts: T(58), findingType: "Impact:IAMUser/AnomalousModelInvocation", gdSeverity: 2,
      title: "An IAM identity invoked an Amazon Bedrock or Amazon SageMaker AI model in a way that deviates from the established baseline for the identity or account.",
      api: "InvokeModelWithResponseStream", serviceName: "bedrock.amazonaws.com", callerType: "Remote IP", srcIp: atk, resourceType: "AccessKey", userType: "IAMUser", userName: keyUser, count: 6_204,
      extra: { "aws.guardduty.resource.modelDetails": JSON.stringify([{ modelId: SONNET }]) }, severity: "low", mitre: "T1496.004", tactic: "Impact",
      description: `GuardDuty Impact:IAMUser/AnomalousModelInvocation for ${keyUser}: a new address, a new user agent and a model this identity never invoked, 6204 invocations from ${atk}.` }), edr_scope: "non_edr" as const },
    key({ id: "r7ba13", ts: T(96), eventName: "InvokeModelWithResponseStream", srcIp: atk2, model: SONNET, outcome: "failure", errorCode: "ThrottlingException", severity: "low", mitre: "T1496.004", tactic: "Impact",
      description: `CloudTrail InvokeModelWithResponseStream on ${SONNET} by ${keyUser} from ${atk2} failed with ThrottlingException: the account's quota for the model is used up.` }),
    key({ id: "r7ba14", ts: T(412), eventName: "InvokeModelWithResponseStream", srcIp: OFFICE_EGRESS, userAgent: UA_POC, model: HAIKU, outcome: "failure", errorCode: "ThrottlingException", severity: "low", mitre: "T1496.004", tactic: "Impact",
      description: `CloudTrail InvokeModelWithResponseStream on ${HAIKU} by ${keyUser} from the office address failed with ThrottlingException: the demo service's own call, from where it always runs.` }),
    ticket({ id: "r7ba15", ts: T(431), number: "INC0093310", state: "New", caller: DEV.user, severity: "medium",
      shortDescription: "Claims summary demo returns throttling errors on every request; customer demo due today",
      extra: { "servicenow.category": "Application", "servicenow.assignment_group": "ML Platform", "servicenow.priority": "3 - Moderate",
        "servicenow.work_notes": "The demo service gets ThrottlingException on every request since it started today. Nothing was deployed this week. The customer demo is due today." },
      description: "ServiceNow incident INC0093310 (New): the claims summary demo service is throttled on every request, with no recent deployment and a customer demo due today." }),
  ], "inc:r7:bedrock-api-key");
}

// ══════════════════════════════════════════════════════════════════════════════
// family ai-model-api-abuse, Azure: a forgotten pilot account's key used at night
// ══════════════════════════════════════════════════════════════════════════════
function aoaiPilotKeyNightUse(): TelemetryEvent[] {
  const T = at("2026-11-24T02:12:00Z");
  const PILOT: AzureAiResource = { subscriptionId: SUB, resourceGroup: "rg-innovation-lab", account: "aoai-labs-neu", region: "northeurope" };
  const PROD: AzureAiResource = { subscriptionId: SUB, resourceGroup: "rg-claims-prod", account: "aoai-claims-weu", region: "westeurope" };
  const pilot = { resource: PILOT, deployment: "gpt-4o-labs" };
  const prod = { resource: PROD, deployment: "gpt-4o-claims" };
  const APP_EGRESS = "203.0.113.72";     // the claims app's outbound address (the load test runs through it)
  const APP_MI = "5c1e7a94-2b60-4d3f-8e15-9a7c04d2b6f1";
  const atk = "198.51.100.212", atk2 = "192.0.2.87";
  const NL: GeoLite = { country: "Netherlands", iso: "NL", city: "Amsterdam", lat: 52.3676, lon: 4.9041 };
  const SG: GeoLite = { country: "Singapore", iso: "SG", city: "Singapore", lat: 1.3521, lon: 103.8198 };
  const call = (id: string, min: number, ip: string, reqLen: number, respLen: number, status: 200 | 429 = 200) => azureOpenAiRequest({
    ...pilot, id, ts: T(min), callerIp: ip, status, durationMs: status === 200 ? 21_400 + (reqLen % 900) : 28, requestLength: reqLen, responseLength: respLen, stream: status === 200,
    severity: status === 200 ? "medium" : "low", mitre: "T1496.004", tactic: "Impact",
    description: status === 200
      ? `Azure OpenAI RequestResponse log on ${PILOT.account}: ChatCompletions_Create on ${pilot.deployment}, HTTP 200, streaming, ${reqLen.toLocaleString("en-US")} bytes in, caller ${ip.replace(/\.\d+$/, ".***")}, no caller object id.`
      : `Azure OpenAI RequestResponse log on ${PILOT.account}: ChatCompletions_Create on ${pilot.deployment}, HTTP 429, caller ${ip.replace(/\.\d+$/, ".***")}: the deployment's rate limit is reached.`,
  });
  return withIncident([
    benign(azureActivity({ id: "r7ap01", ts: T(-58_990), resource: PILOT, operation: "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION", caller: DEV.user, callerIp: OFFICE_EGRESS, severity: "low",
      description: `Azure Activity Log: ${DEV.user} listed the keys of ${PILOT.account} from the office address.` }),
      "The pilot's owner reading the key to configure the pilot app, six weeks ago, from the office. It is the only key listing on this account in the Activity Log."),
    benign(azureOpenAiRequest({ ...pilot, id: "r7ap02", ts: T(-17_260), callerIp: OFFICE_EGRESS, status: 200, durationMs: 1_620, requestLength: 2_840, responseLength: 1_310, severity: "informational",
      description: `Azure OpenAI RequestResponse log on ${PILOT.account}: ChatCompletions_Create on ${pilot.deployment}, HTTP 200, 2,840 bytes in, 1,310 out, caller in the office range, no caller object id.` }),
      "The pilot app in the office lab, twelve days ago in the afternoon: the last time the account was used before tonight. Key authentication, so no object id, as on every call to this account."),
    benign(ticket({ id: "r7ap02b", ts: T(-1_560), table: "change_request", number: "CHG0081204", state: "Implement", caller: "s.patel@nexacorp.com", severity: "informational",
      shortDescription: "Load test of the claims assistant before the renewal season, one announced window",
      extra: { "servicenow.category": "Application", "servicenow.risk": "Low", "servicenow.approved_by": "Change Advisory Board",
        "servicenow.work_notes": `Load test of deployment ${prod.deployment} on ${PROD.account} through the claims app, one announced window, up to 50,000 requests. Throttling (HTTP 429) is expected at the peak.` },
      description: `ServiceNow change CHG0081204 (Implement): a load test of ${prod.deployment} on ${PROD.account} through the claims app, one announced window, up to 50,000 requests, throttling expected at the peak.` }),
      "The change record of the load test: it names the account, the deployment, the path through the claims app and the request ceiling."),
    benign(azureOpenAiRequest({ ...prod, id: "r7ap03", ts: T(-312), callerIp: APP_EGRESS, objectId: APP_MI, status: 429, durationMs: 31, requestLength: 3_120, responseLength: 296, severity: "low",
      description: `Azure OpenAI RequestResponse log on ${PROD.account}: ChatCompletions_Create on ${prod.deployment}, HTTP 429, caller in the claims app's range, caller object id ${APP_MI}.` }),
      "The load test on the production deployment: the claims app's own address and its managed identity, in the evening window its change record announces."),
    benign(defenderAiAlert({ ...prod, id: "r7ap04", ts: T(-296), startTs: T(-340), alert: "walletVolume", clientIp: APP_EGRESS,
      alertDescription: `Requests and responses on deployment ${prod.deployment} are inconsistent with the resource's historical usage.`,
      description: `Defender for Cloud raised Suspected wallet attack - volume anomaly on ${PROD.account}: client IP ${APP_EGRESS}, the claims app's own address.` }),
      "Same alert, innocent cause: the load test, from the claims app's address with its managed identity, inside the window its change record announces."),

    call("r7ap05", 0, atk, 47_912, 3_804),
    defenderAiAlert({ ...pilot, id: "r7ap06", ts: T(3), startTs: T(0), alert: "accessAnomaly", clientIp: atk, geo: NL, asOrg: "hosting provider", severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      alertDescription: `Access to the Azure AI resource ${PILOT.account} deviates from its historical pattern: a new IP range and a new user agent.`,
      description: `Defender for Cloud raised Access anomaly in AI resource on ${PILOT.account}: client IP ${atk}, a hosting provider in the Netherlands.` }),
    call("r7ap07", 4, atk, 51_640, 4_112),
    call("r7ap08", 31, atk2, 49_208, 3_960),
    call("r7ap09", 31.4, atk2, 52_774, 4_406),
    call("r7ap10", 74, atk2, 50_116, 297, 429),
    defenderAiAlert({ ...pilot, id: "r7ap11", ts: T(81), startTs: T(0), alert: "walletVolume", clientIp: atk2, geo: SG, asOrg: "hosting provider", severity: "medium", mitre: "T1496.004", tactic: "Impact",
      alertDescription: `Requests and responses on deployment ${pilot.deployment} are inconsistent with the resource's historical usage.`,
      description: `Defender for Cloud raised Suspected wallet attack - volume anomaly on ${PILOT.account}: client IP ${atk2}, a hosting provider in Singapore.` }),
    sentinel({ id: "r7ap12", ts: T(93), srcIp: atk2, entity: PILOT.account, severity: "high", eventType: "cloud_api_call", mitre: "T1496.004", tactic: "Impact",
      alertName: "Azure OpenAI account with two AI alerts and key-authenticated calls from new networks",
      detail: "Two Defender for Cloud AI alerts on one Azure OpenAI account within two hours, with RequestResponse calls that carry no caller object id from address ranges not seen on the account in 30 days.",
      startTime: T(0), endTime: T(81),
      extendedProperties: { Resource: PILOT.account, Deployment: pilot.deployment, "Client IPs": [atk, atk2], Alerts: 2, "Caller object id": "(empty)" },
      description: `Microsoft Sentinel grouped two AI alerts on ${PILOT.account} with key-authenticated calls from ${atk} and ${atk2}.` }),
  ], "inc:r7:aoai-pilot-key");
}

export const AI_ROUND7_STORIES: AiStoryDef[] = [
  { id: "ai-bedrock-api-key-outside-use", title: "Bedrock API Key of a Proof of Concept Used from Outside Until the Model Quota Throttles",
    complexity: "advanced", family: "ai-model-api-abuse", mode: "team", companies: AWS_SHOPS, seat: "developer", officeEgress: OFFICE_EGRESS, events: authoredFor("rocketstack", bedrockApiKeyOutsideUse()) },
  { id: "ai-aoai-pilot-key-night-use", title: "Forgotten Pilot Azure OpenAI Account Called at Night from Outside Addresses with Its Key",
    complexity: "foundation", family: "ai-model-api-abuse", mode: "team", companies: AZURE_SHOPS, seat: "it", officeEgress: OFFICE_EGRESS, events: aoaiPilotKeyNightUse() },
];

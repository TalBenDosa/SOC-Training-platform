/**
 * Amazon Bedrock model invocation logs (card: docs/log-schemas/cloud-aws-bedrock.md).
 *
 * One record per bedrock-runtime call (Converse, ConverseStream, InvokeModel, InvokeModelWithResponseStream) as
 * Bedrock delivers it to CloudWatch Logs or S3 when model invocation logging is on. The format is the same for both
 * destinations: https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#model-invocation-log-format
 * Fields: `schemaType` (always ModelInvocationLog), `schemaVersion`, `timestamp`, `accountId`, `region`,
 * `requestId`, `operation`, `modelId`, `identity.arn`, optional `requestMetadata`, and `input` / `output` with their
 * content type, token count and the body JSON (up to 100 KB; larger bodies go to S3 and are omitted here).
 *
 * This is not a CloudTrail record (aws_cloudtrail returns null for it): it carries the token counts and the bodies,
 * CloudTrail carries neither. Not in it: the caller's address and user agent.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";
import { arnAccount, awsAccountId, awsPartition, awsRegion, rehomeArns, rs } from "./cloud-shared";

type Rec = Record<string, unknown>;

const KIND: KindSchema = {
  required: ["schemaType", "schemaVersion", "timestamp", "accountId", "region", "requestId", "operation", "modelId", "identity.arn"],
  optional: ["input.inputContentType", "input.inputTokenCount", "output.outputContentType", "output.outputTokenCount"],
  openPrefixes: ["requestMetadata", "input.inputBodyJson", "output.outputBodyJson"],
};
const OPERATIONS = new Set(["Converse", "ConverseStream", "InvokeModel", "InvokeModelWithResponseStream"]);

export function kindOf(r: Rec): string | null { return r.schemaType === "ModelInvocationLog" ? "ModelInvocationLog" : null; }
export function isBedrockInvocationLog(ev: TelemetryEvent): boolean { return (ev.raw ?? {})["schemaType"] === "ModelInvocationLog"; }

const num = (v: unknown) => { const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN; return Number.isFinite(n) ? n : undefined; };

function fromTelemetry(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (!isBedrockInvocationLog(ev)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const timeMs = Date.parse(ev.ts);
  const op = rs(r, "operation");
  const model = rs(r, "modelId");
  const arn = rs(r, "identity.arn");
  if (!Number.isFinite(timeMs) || !op || !OPERATIONS.has(op) || !model || !arn) return null;
  const acct = awsAccountId(ev, ctx);
  const region = rs(r, "region") ?? awsRegion(ev, false, ctx.tenant.awsRegion);
  const part = awsPartition(region);
  const record: Rec = {
    schemaType: "ModelInvocationLog",
    schemaVersion: rs(r, "schemaVersion") ?? "1.0",
    timestamp: new Date(timeMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
    accountId: acct,
    region,
    requestId: rs(r, "requestId") ?? ctx.uuid(`${ev.id}:bedrockreq`),
    operation: op,
    modelId: model,
    identity: { arn },
  };
  const meta = r.requestMetadata;
  if (meta && typeof meta === "object" && !Array.isArray(meta)) record.requestMetadata = meta;
  const side = (k: "input" | "output") => {
    const o: Rec = {};
    const ct = rs(r, `${k}.${k}ContentType`); if (ct) o[`${k}ContentType`] = ct;
    const body = r[`${k}.${k}BodyJson`] ?? (r[k] as Rec | undefined)?.[`${k}BodyJson`];
    if (body && typeof body === "object") o[`${k}BodyJson`] = body;
    const n = num(r[`${k}.${k}TokenCount`]); if (n !== undefined) o[`${k}TokenCount`] = n;
    if (Object.keys(o).length) record[k] = o;
  };
  side("input"); side("output");
  // The authored account in the model and identity ARNs becomes the record's account (one account per record).
  const authored = rs(r, "accountId") ?? arnAccount(arn);
  const out = rehomeArns(record, part, acct, region);
  if (authored && authored !== acct) {
    for (const k of ["modelId"] as const) out[k] = String(out[k]).replace(`:${authored}:`, `:${acct}:`);
    (out.identity as Rec).arn = String((out.identity as Rec).arn).replace(`:${authored}:`, `:${acct}:`);
  }
  return { sourceId: "aws_bedrock", kind: "ModelInvocationLog", format: "json", record: out, timeMs };
}

const useCases: UseCase[] = [
  {
    id: "aws_bedrock.token-burst-per-principal", title: "One principal invoking a model far more than usual",
    sourceId: "aws_bedrock", severity: "medium", mitre: ["T1496", "T1078.004"],
    description: "Many model invocations by one identity.arn within ten minutes. A stolen key used for LLMjacking, or a partner key used to extract a model's behaviour, shows as a dense run of calls by one principal; the token counts show what it cost.",
    logic: "// CloudWatch Logs Insights (model invocation log group)\nfields identity.arn, operation, modelId, input.inputTokenCount, output.outputTokenCount\n| stats count() as calls, sum(input.inputTokenCount) as inTokens by identity.arn, modelId, bin(10m)\n| filter calls >= 50",
    match: { field: "schemaType", op: "eq", value: "ModelInvocationLog" },
    threshold: { groupBy: ["identity.arn"], count: 50, windowSec: 600 },
    falsePositives: ["A batch evaluation job run by the ML team under its own role"],
  },
  {
    id: "aws_bedrock.iam-user-invocation", title: "Model invoked with long-term IAM user keys",
    sourceId: "aws_bedrock", severity: "low", mitre: ["T1078.004"],
    description: "identity.arn is an IAM user (arn:aws:iam::...:user/...), not a role session. Applications on AWS normally call Bedrock with a role; a user's access key works from anywhere and is the credential that leaks in code and CI logs.",
    logic: "// CloudWatch Logs Insights\nfields @timestamp, identity.arn, operation, modelId\n| filter identity.arn like /:user\\//",
    match: { field: "identity.arn", op: "regex", value: ":user/" },
    falsePositives: ["A partner integration that was issued an IAM user on purpose"],
  },
];

export const source: NativeSource = {
  schema: {
    sourceId: "aws_bedrock", category: "cloud", card: "cloud-aws-bedrock.md", product: "Amazon Bedrock invocation logs", format: "json",
    vendorMatch: ["aws cloudwatch", "bedrock"], telemetrySources: ["cloudtrail"], kinds: { ModelInvocationLog: KIND },
  },
  fromTelemetry,
  useCases,
};

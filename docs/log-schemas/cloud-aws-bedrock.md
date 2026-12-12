# Amazon Bedrock model invocation log: log schema card

One record per bedrock-runtime call (Converse, ConverseStream, InvokeModel, InvokeModelWithResponseStream) when model
invocation logging is on. JSON-native. Checked 2026-12-12. Module: `aws_bedrock` (src/lib/logs/native/sources/aws_bedrock.ts).

## 1. Official source

- Monitor model invocation using CloudWatch Logs and Amazon S3, "Log entry format":
  https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html

## 2. Native format and delivery

- Off by default. When on, Bedrock delivers each record to a CloudWatch Logs group (log stream
  `aws/bedrock/modelinvocations`) and / or to S3 (gzipped JSON batches). The record format is the same for both.
- Not a CloudTrail record. CloudTrail has the API call's management metadata; this log has the token counts and,
  up to 100 KB, the request and response bodies (larger bodies go to S3 and are omitted from the record).
- Every field is written by Bedrock except `requestMetadata`, which the caller may supply.

## 3. Fields

`schemaType` (always ModelInvocationLog), `schemaVersion`, `timestamp` (ISO 8601), `accountId`, `region`,
`requestId`, `operation`, `modelId` (model id, inference profile or provisioned model ARN), `identity.arn` (the
IAM user or role session that called), `requestMetadata` (optional), `input.inputContentType`,
`input.inputBodyJson`, `input.inputTokenCount`, `output.outputContentType`, `output.outputBodyJson`,
`output.outputTokenCount`. Not in the record: the caller's address and user agent (CloudTrail has those).

## 4. Sample

```json
{
  "schemaType": "ModelInvocationLog",
  "schemaVersion": "1.0",
  "timestamp": "2026-10-21T01:00:13Z",
  "accountId": "677005474693",
  "region": "us-east-1",
  "requestId": "18950938-882d-dcdd-cf47-a7e2c266123f",
  "operation": "InvokeModel",
  "modelId": "arn:aws:bedrock:us-east-1:677005474693:provisioned-model/q4t8m2r6v1ks",
  "identity": {
    "arn": "arn:aws:iam::677005474693:user/svc-partner-meridian"
  },
  "input": {
    "inputContentType": "application/json",
    "inputTokenCount": 1284
  },
  "output": {
    "outputContentType": "application/json",
    "outputTokenCount": 412
  }
}
```

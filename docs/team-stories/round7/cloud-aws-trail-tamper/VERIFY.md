# CloudTrail evasion: verification

Stories: `cloud-aws-trail-tamper-selectors-stop` (team, core) and `cloud-aws-trail-tamper-delete` (solo).

## Level 1: each log on its own

Every row has an entry in `evidence.json` (`rows[]`) naming the document that shows the operation and the fields checked. What could not be verified is under `unverified` there and was left out of the rows unless it says otherwise.

| Record | Real and spelled so | Would this source record it | Fields and values |
|---|---|---|---|
| `DescribeTrails`, `GetTrailStatus`, `GetEventSelectors` | yes (S5, S15) | management events, read-only | `trailName` for the selectors (S15); `name` for the status (inferred, flagged) |
| `PutEventSelectors` | yes (S10) | management event, a write | `trailName`, `eventSelectors[]` with `readWriteType`, `includeManagementEvents`, `dataResources`, `excludeManagementEventSources`; the response repeats the selectors |
| `StopLogging`, `DeleteTrail` | yes (S13, S14) | management events, writes | `name`, no response |
| GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` | current type (S7) | from GuardDuty's own management-event stream (S6) | severity 2 (Low) |
| GuardDuty `Discovery:S3/AnomalousBehavior`, `Exfiltration:S3/AnomalousBehavior` | current types (S8) | S3 Protection, independent of trail configuration (S9) | severity 2 and 8, resource `S3Bucket` |

## Level 2: the logs as a story (team)

**First sign, and is the look-alike a trap?** The finding "AWS CloudTrail logging was disabled" arrives as Low. The look-alike is an approved `PutEventSelectors` on the same trail by a security engineer. The two selector changes have the same shape; only the values differ (`All` with two buckets named, against `WriteOnly` with none).

**Can every step be proven, do the pivots match?** Yes, asserted on all three companies: one key and one address on every attack row and on all three findings; one trail name throughout; after the narrowing the trail shows exactly one more record for this key, the `StopLogging` call, which is a write and therefore still matches the write-only selector; it is the trail's last record; every finding is later than it.

**Is the order possible?** This is the part that needed care. With management events write-only, a later read call would not be recorded, so the story has none after the narrowing. `StopLogging` is a write, so the narrowed trail still records it. Had the selectors excluded management events altogether, `StopLogging` could not appear in the trail and `PutEventSelectors` would be the last record; the story keeps `includeManagementEvents` true so that both tampering calls are provable. After the stop nothing is in the trail, and the remaining rows are GuardDuty findings, which do not depend on it (S6, S9).

**Contradictions.** None found in the render. The bucket named by the two S3 findings is one of the two the approved change had kept in the data events, so the analyst can see that its reads were being logged until the narrowing.

**A step claimed with no row?** The S3 activity after the stop has, by design, no CloudTrail row. It is claimed only by the findings that report it, not by any description.

**Would the product raise these alerts?** The Stealth finding: the AWS page describes it as informing that a trail was disabled and says it can be triggered by a deletion or update; for `StopLogging` this is the natural reading but it is flagged. The two S3 findings are behavioural (a log shipper that never reads finance objects); plausible, not certain. Titles are the types' statements from the AWS pages.

## Level 2: the solo twin

A person's Identity Center session from an outside address, the deletion path. The trail's last record is `DeleteTrail`; the look-alike is an approved deletion of a duplicate trail from the office. The same assertions hold. The existing solo story with `StopLogging` (organization escape) is a different plot: there the trail is one step on the way out of the organization.

## Engine behaviour observed (not story defects)

- A GuardDuty finding's `description` is the native module's generic sentence. Since 2026-11-29 `service.eventFirstSeen` and `eventLastSeen` are the time of the call the finding describes (`createdAt` is later) and `accessKeyDetails.principalId` of a role session ends with the session name, as in the CloudTrail record. A finding with no single call behind it in the trail (GuardDuty seeing what the stopped trail does not) carries an authored activity time shortly before it.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Appendix A: where the story is offered, and one line per rendered record on every company

`teamStoryPool` per demo company and difficulty and per Environment of a named organisation, then the team timeline with the story pinned on each company, then the solo twin.

POOL rocketstack: easy=false medium=true hard=false | solo twin in any team pool=false
POOL globallogis: easy=false medium=true hard=false | solo twin in any team pool=false
POOL quantumbank: easy=false medium=true hard=false | solo twin in any team pool=false
NAMED ORG env aws: easy=false medium=true hard=false
NAMED ORG env azure+aws: easy=false medium=true hard=false
NAMED ORG env azure+linux: easy=false medium=false hard=false

TIMELINE rocketstack medium pinned: 117 entries, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00__17 | 2026-01-01 08:03:58 | ServiceNow | change_request CHG0064133 | | |
| r7ta01__20 | 2026-01-01T08:04:40Z | CloudTrail us-east-1 | GetEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/r.cohen@rocketstack.io ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.220 |
| r7ta02__26 | 2026-01-01T08:05:50Z | CloudTrail us-east-1 | PutEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/r.cohen@rocketstack.io ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.220 |
| r7ta03__30 | 2026-01-01T08:06:47Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta04__33 | 2026-01-01T08:07:28Z | CloudTrail us-east-1 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta05__38 | 2026-01-01T08:08:37Z | CloudTrail us-east-1 | GetEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta06__42 | 2026-01-01T08:09:16Z | CloudTrail us-east-1 | PutEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta07__45 | 2026-01-01T08:09:55Z | CloudTrail us-east-1 | StopLogging org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta08__47 | 2026-01-01T08:10:22.753Z | GuardDuty us-east-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.233 |
| r7ta09__52 | 2026-01-01T08:11:30.142Z | GuardDuty us-east-1 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket rocketstack-finance-reports | 192.0.2.233 |
| r7ta10__57 | 2026-01-01T08:12:24.627Z | GuardDuty us-east-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket rocketstack-finance-reports | 192.0.2.233 |

TIMELINE globallogis medium pinned: 163 entries, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00__20 | 2026-01-01 08:04:20 | ServiceNow | change_request CHG0064133 | | |
| r7ta01__25 | 2026-01-01T08:05:24Z | CloudTrail eu-central-1 | GetEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/t.braun@globallogis.de ASIAJ4TW9ZB6MEXAMPLE | 192.0.2.240 |
| r7ta02__31 | 2026-01-01T08:06:41Z | CloudTrail eu-central-1 | PutEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/t.braun@globallogis.de ASIAJ4TW9ZB6MEXAMPLE | 192.0.2.240 |
| r7ta03__34 | 2026-01-01T08:07:20Z | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta04__38 | 2026-01-01T08:08:12Z | CloudTrail eu-central-1 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta05__42 | 2026-01-01T08:09:01Z | CloudTrail eu-central-1 | GetEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta06__46 | 2026-01-01T08:09:53Z | CloudTrail eu-central-1 | PutEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta07__52 | 2026-01-01T08:10:50Z | CloudTrail eu-central-1 | StopLogging org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta08__58 | 2026-01-01T08:12:08.423Z | GuardDuty eu-central-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.147 |
| r7ta09__63 | 2026-01-01T08:13:12.598Z | GuardDuty eu-central-1 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket globallogis-finance-reports | 192.0.2.147 |
| r7ta10__66 | 2026-01-01T08:13:53.697Z | GuardDuty eu-central-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket globallogis-finance-reports | 192.0.2.147 |

TIMELINE quantumbank medium pinned: 150 entries, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00__20 | 2026-01-01 08:04:34 | ServiceNow | change_request CHG0064133 | | |
| r7ta01__26 | 2026-01-01T08:05:56Z | CloudTrail eu-central-2 | GetEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/a.keller@quantumbank.ch ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.240 |
| r7ta02__30 | 2026-01-01T08:06:48Z | CloudTrail eu-central-2 | PutEventSelectors org-audit-trail | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/a.keller@quantumbank.ch ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.240 |
| r7ta03__36 | 2026-01-01T08:07:57Z | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta04__40 | 2026-01-01T08:08:53Z | CloudTrail eu-central-2 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta05__45 | 2026-01-01T08:10:06Z | CloudTrail eu-central-2 | GetEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta06__53 | 2026-01-01T08:11:40Z | CloudTrail eu-central-2 | PutEventSelectors org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta07__59 | 2026-01-01T08:13:06Z | CloudTrail eu-central-2 | StopLogging org-audit-trail | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta08__65 | 2026-01-01T08:14:30.647Z | GuardDuty eu-central-2 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.191 |
| r7ta09__70 | 2026-01-01T08:15:40.808Z | GuardDuty eu-central-2 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket quantumbank-finance-reports | 192.0.2.191 |
| r7ta10__77 | 2026-01-01T08:17:02.258Z | GuardDuty eu-central-2 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE; bucket quantumbank-finance-reports | 192.0.2.191 |

######## SOLO cloud-aws-trail-tamper-delete on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7tb00 | 2026-11-20 19:00:00 | ServiceNow | change_request CHG0064098 | | |
| r7tb01 | 2026-11-20T19:10:00Z | CloudTrail us-east-1 | DeleteTrail legacy-dev-trail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/n.shapiro@rocketstack.io ASIAQ9HM3TC7WEXAMPLE | 198.51.100.220 |
| r7tb02 | 2026-11-24T19:40:00Z | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb03 | 2026-11-24T19:40:30Z | CloudTrail us-east-1 | ListBuckets | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb04 | 2026-11-24T19:41:12Z | CloudTrail us-east-1 | DescribeTrails | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb05 | 2026-11-24T19:41:36Z | CloudTrail us-east-1 | GetTrailStatus workload-account-trail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb06 | 2026-11-24T19:41:54Z | CloudTrail us-east-1 | GetEventSelectors workload-account-trail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb07 | 2026-11-24T19:44:00Z | CloudTrail us-east-1 | DeleteTrail workload-account-trail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb08 | 2026-11-24T19:45:30.000Z | GuardDuty us-east-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (DeleteTrail) | AssumedRole AWSReservedSSO_CloudOps_2e7b90d4c6a1f358 ASIAX2LD8KR5VEXAMPLE | 192.0.2.223 |
| r7tb09 | 2026-11-24T20:11:00.000Z | GuardDuty us-east-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | AssumedRole AWSReservedSSO_CloudOps_2e7b90d4c6a1f358 ASIAX2LD8KR5VEXAMPLE; bucket rocketstack-hr-archive | 192.0.2.223 |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Refreshed 2026-11-29 after the shared changes of the pass-role QA round: feed lines name the call and its caller,
GuardDuty findings carry the call's time, the session name and a placed address, access key ids of every row have one form.
Each block is one feed row: the feed's own line, then the native record the row opens to. Times are the
session's (the engine re-times the story), outside addresses are the session's draw.

```
TIMELINE rocketstack medium pinned: 108 entries, 11 story rows
first story row at index 12, last at 37

=== r7ta00  index 12  2026-01-01T08:02:43.678Z  vendor=ServiceNow ITSM  severity=informational
description: Ticket CHG0064133 (Closed Complete): CloudTrail cost: stop logging S3 data events for the build-artifacts bucket on org-audit-trail
servicenow
{
 "result": {
  "sys_id": "bf93864591221cb1c635ca182f487e06",
  "number": "CHG0064133",
  "sys_class_name": "change_request",
  "state": "-5",
  "active": "true",
  "short_description": "CloudTrail cost: stop logging S3 data events for the build-artifacts bucket on org-audit-trail",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/3441273c604b4751ac901670106d503f",
   "value": "3441273c604b4751ac901670106d503f"
  },
  "opened_at": "2026-01-01 08:02:43",
  "sys_created_on": "2026-01-01 08:02:43",
  "sys_updated_on": "2026-01-01 08:02:43",
  "sys_updated_by": "system",
  "sys_mod_count": "0",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}

=== r7ta01  index 14  2026-01-01T08:03:13.278Z  vendor=AWS CloudTrail  severity=low
description: d.shapira called GetEventSelectors
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7EDCFF278CCF44CB4:d.shapira@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/d.shapira@rocketstack.io",
  "accountId": "677005474693",
  "accessKeyId": "ASIAJ4TW9ZB6MEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA7EDCFF278CCF44CB4",
    "arn": "arn:aws:iam::677005474693:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35",
    "accountId": "677005474693",
    "userName": "AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:21:56Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:13Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "GetEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "trailName": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "e9e189e3-898f-486f-be75-c9721523c41a",
 "eventID": "63bf2154-34af-47e7-8b9e-d18234d7646a",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta02  index 16  2026-01-01T08:03:41.136Z  vendor=AWS CloudTrail  severity=high
description: Security audit log cleared
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7EDCFF278CCF44CB4:d.shapira@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/d.shapira@rocketstack.io",
  "accountId": "677005474693",
  "accessKeyId": "ASIAJ4TW9ZB6MEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA7EDCFF278CCF44CB4",
    "arn": "arn:aws:iam::677005474693:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35",
    "accountId": "677005474693",
    "userName": "AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:21:56Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:41Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "PutEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "trailName": "org-audit-trail",
  "eventSelectors": [
   {
    "readWriteType": "All",
    "includeManagementEvents": true,
    "dataResources": [
     {
      "type": "AWS::S3::Object",
      "values": [
       "arn:aws:s3:::rocketstack-finance-reports/",
       "arn:aws:s3:::rocketstack-partner-exports/"
      ]
     }
    ],
    "excludeManagementEventSources": []
   }
  ]
 },
 "responseElements": {
  "eventSelectors": [
   {
    "readWriteType": "All",
    "includeManagementEvents": true,
    "dataResources": [
     {
      "type": "AWS::S3::Object",
      "values": [
       "arn:aws:s3:::rocketstack-finance-reports/",
       "arn:aws:s3:::rocketstack-partner-exports/"
      ]
     }
    ],
    "excludeManagementEventSources": []
   }
  ]
 },
 "requestID": "63c8d7fd-bcd5-4535-88ef-05b89afb112d",
 "eventID": "ff6971c3-3241-4882-aad3-70f3640e9d5c",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta03  index 18  2026-01-01T08:04:11.384Z  vendor=AWS CloudTrail  severity=low
description: svc-log-shipper called GetCallerIdentity
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA3787B0D42EFF83BAC",
  "arn": "arn:aws:iam::677005474693:user/svc-log-shipper",
  "accountId": "677005474693",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:04:11Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.212",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "581e6d20-b96d-4506-a58f-6ec9da98db16",
 "eventID": "ae1728b9-8fbe-4482-8e59-b4e1d47f6c3f",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
 }
}

=== r7ta04  index 20  2026-01-01T08:04:37.458Z  vendor=AWS CloudTrail  severity=low
description: svc-log-shipper called DescribeTrails
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA3787B0D42EFF83BAC",
  "arn": "arn:aws:iam::677005474693:user/svc-log-shipper",
  "accountId": "677005474693",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:04:37Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "DescribeTrails",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.212",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "18d57213-b8ef-409c-a9d9-1386f703d35b",
 "eventID": "bd18a863-1d72-4ac3-bf64-20bad09edd07",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta05  index 22  2026-01-01T08:05:06.001Z  vendor=AWS CloudTrail  severity=low
description: svc-log-shipper called GetEventSelectors
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA3787B0D42EFF83BAC",
  "arn": "arn:aws:iam::677005474693:user/svc-log-shipper",
  "accountId": "677005474693",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:05:06Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "GetEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.212",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "trailName": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "0462dd4a-6c04-41b9-b50f-a6c64d40d569",
 "eventID": "8e93525e-28a2-4996-bf0d-c43ec27f6dff",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta06  index 24  2026-01-01T08:05:30.941Z  vendor=AWS CloudTrail  severity=high
description: Security audit log cleared
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA3787B0D42EFF83BAC",
  "arn": "arn:aws:iam::677005474693:user/svc-log-shipper",
  "accountId": "677005474693",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:05:30Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "PutEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.212",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "trailName": "org-audit-trail",
  "eventSelectors": [
   {
    "readWriteType": "WriteOnly",
    "includeManagementEvents": true,
    "dataResources": [],
    "excludeManagementEventSources": []
   }
  ]
 },
 "responseElements": {
  "eventSelectors": [
   {
    "readWriteType": "WriteOnly",
    "includeManagementEvents": true,
    "dataResources": [],
    "excludeManagementEventSources": []
   }
  ]
 },
 "requestID": "ad1af6ec-5ca4-4dcf-9ed8-fec01f46204a",
 "eventID": "0e3d1daa-f0d1-4c50-8331-7013a2f71a6a",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta07  index 29  2026-01-01T08:06:09.872Z  vendor=AWS CloudTrail  severity=high
description: Security audit log cleared
aws_cloudtrail
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA3787B0D42EFF83BAC",
  "arn": "arn:aws:iam::677005474693:user/svc-log-shipper",
  "accountId": "677005474693",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:06:09Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "StopLogging",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.212",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "name": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "b8ac7e2f-e72e-4333-83b5-3e51126f10f0",
 "eventID": "61c40a6b-2b48-402b-968b-82ec04b406c8",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "cloudtrail.us-east-1.amazonaws.com"
 }
}

=== r7ta08  index 31  2026-01-01T08:06:35.070Z  vendor=AWS GuardDuty  severity=low  alert
description: Alert: Stealth:IAMUser/CloudTrailLoggingDisabled
aws_guardduty
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "ecd6ba01c5e2a0303af92be52c1f393c",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/ecd6ba01c5e2a0303af92be52c1f393c",
 "type": "Stealth:IAMUser/CloudTrailLoggingDisabled",
 "resource": {
  "resourceType": "AccessKey",
  "accessKeyDetails": {
   "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
   "principalId": "AIDA3787B0D42EFF83BAC",
   "userType": "IAMUser",
   "userName": "svc-log-shipper"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "StopLogging",
    "serviceName": "cloudtrail.amazonaws.com",
    "callerType": "Remote IP",
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.212",
     "organization": {
      "asn": "12849",
      "asnOrg": "HOT-NET INTERNET SERVICES LTD.",
      "isp": "hot-net internet services ltd.",
      "org": "hot-net internet services ltd."
     },
     "country": {
      "countryName": "Israel",
      "countryCode": "IL"
     },
     "city": {
      "cityName": "Tel Aviv"
     },
     "geoLocation": {
      "lat": 32.0809,
      "lon": 34.7806
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:06:09.872Z",
  "eventLastSeen": "2026-01-01T08:06:09.872Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:06:35.070Z",
 "updatedAt": "2026-01-01T08:06:35.070Z",
 "title": "AWS CloudTrail logging was disabled.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Stealth (cloud trail logging disabled)."
}

=== r7ta09  index 33  2026-01-01T08:07:02.435Z  vendor=AWS GuardDuty  severity=low  alert
description: Alert: Discovery:S3/AnomalousBehavior
aws_guardduty
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "b664623c77bfa42a623b2a5539f4051b",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/b664623c77bfa42a623b2a5539f4051b",
 "type": "Discovery:S3/AnomalousBehavior",
 "resource": {
  "resourceType": "S3Bucket",
  "s3BucketDetails": [
   {
    "arn": "arn:aws:s3:::rocketstack-finance-reports",
    "name": "rocketstack-finance-reports",
    "type": "Destination",
    "owner": {
     "id": "2e177c92d3d0a6a0fe935f7e09df2afb6c39c64bc635d42cb8c46cb1c4d16e11"
    },
    "publicAccess": {
     "effectivePermission": "NOT_PUBLIC"
    }
   }
  ],
  "accessKeyDetails": {
   "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
   "principalId": "AIDA3787B0D42EFF83BAC",
   "userType": "IAMUser",
   "userName": "svc-log-shipper"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "ListObjects",
    "serviceName": "s3.amazonaws.com",
    "callerType": "Remote IP",
    "affectedResources": {
     "AWS::S3::Bucket": "rocketstack-finance-reports"
    },
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.212",
     "organization": {
      "asn": "12849",
      "asnOrg": "HOT-NET INTERNET SERVICES LTD.",
      "isp": "hot-net internet services ltd.",
      "org": "hot-net internet services ltd."
     },
     "country": {
      "countryName": "Israel",
      "countryCode": "IL"
     },
     "city": {
      "cityName": "Tel Aviv"
     },
     "geoLocation": {
      "lat": 32.0809,
      "lon": 34.7806
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:06:59.947Z",
  "eventLastSeen": "2026-01-01T08:06:59.947Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:07:02.435Z",
 "updatedAt": "2026-01-01T08:07:02.435Z",
 "title": "An API commonly used to discover S3 objects was invoked in an anomalous way.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}

=== r7ta10  index 37  2026-01-01T08:08:00.082Z  vendor=AWS GuardDuty  severity=high  alert
description: Alert: Exfiltration:S3/AnomalousBehavior
aws_guardduty
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "34e1e2e355f38fca19ea9a8db971c5ea",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/34e1e2e355f38fca19ea9a8db971c5ea",
 "type": "Exfiltration:S3/AnomalousBehavior",
 "resource": {
  "resourceType": "S3Bucket",
  "s3BucketDetails": [
   {
    "arn": "arn:aws:s3:::rocketstack-finance-reports",
    "name": "rocketstack-finance-reports",
    "type": "Destination",
    "owner": {
     "id": "2e177c92d3d0a6a0fe935f7e09df2afb6c39c64bc635d42cb8c46cb1c4d16e11"
    },
    "publicAccess": {
     "effectivePermission": "NOT_PUBLIC"
    }
   }
  ],
  "accessKeyDetails": {
   "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
   "principalId": "AIDA3787B0D42EFF83BAC",
   "userType": "IAMUser",
   "userName": "svc-log-shipper"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "GetObject",
    "serviceName": "s3.amazonaws.com",
    "callerType": "Remote IP",
    "affectedResources": {
     "AWS::S3::Bucket": "rocketstack-finance-reports"
    },
    "remoteIpDetails": {
     "ipAddressV4": "192.0.2.212",
     "organization": {
      "asn": "12849",
      "asnOrg": "HOT-NET INTERNET SERVICES LTD.",
      "isp": "hot-net internet services ltd.",
      "org": "hot-net internet services ltd."
     },
     "country": {
      "countryName": "Israel",
      "countryCode": "IL"
     },
     "city": {
      "cityName": "Tel Aviv"
     },
     "geoLocation": {
      "lat": 32.0809,
      "lon": 34.7806
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:07:49.273Z",
  "eventLastSeen": "2026-01-01T08:07:49.273Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:08:00.082Z",
 "updatedAt": "2026-01-01T08:08:00.082Z",
 "title": "An IAM entity invoked an S3 API in a suspicious way.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Exfiltration (anomalous behavior)."
}
```

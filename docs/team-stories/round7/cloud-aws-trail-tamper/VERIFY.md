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

**The key's ordinary use (added 2026-12-01, release merge).** On QuantumBank the tell check found the attack rows the
only CloudTrail rows without `sessionContext`: the look-alike is an Identity Center session and that seed's background
held role sessions only, so an IAM user record marked the attack by shape. Row r7ta02b is the log shipper itself: the
same key calling `GetCallerIdentity` from the office egress, where the SIEM collector runs, with the collector's own
Boto3 build. Same key, same call and the same IAM user record as r7ta03; the address and the client separate them. The
row renders on all three companies with the company's own office egress, account and home Region. QuantumBank, team
feed, story pinned (feed row 18, benign, low; r7ta03 follows as row 19 from an outside address):

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "IAMUser",
  "principalId": "AIDA70D1358FE14AB5055",
  "arn": "arn:aws:iam::208340629191:user/svc-log-shipper",
  "accountId": "208340629191",
  "accessKeyId": "AKIAC7RN5XQ2LEXAMPLE",
  "userName": "svc-log-shipper"
 },
 "eventTime": "2026-01-01T08:04:05Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "eu-central-2",
 "sourceIPAddress": "198.51.100.240",
 "userAgent": "Boto3/1.34.131 md/Botocore#1.34.131 ua/2.0 os/linux#6.1.0-21-amd64 md/arch#x86_64 lang/python#3.11.2 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.34.131",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "6d2b758b-8b5f-4c9e-9601-6c602f4bf06c",
 "eventID": "8aa01564-c1ea-4e47-b883-1cf521c80509",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "208340629191",
 "eventCategory": "Management",
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "sts.eu-central-2.amazonaws.com"
 }
}
```

## Level 2: the solo twin

A person's Identity Center session from an outside address, the deletion path. The trail's last record is `DeleteTrail`; the look-alike is an approved deletion of a duplicate trail from the office. The same assertions hold. The existing solo story with `StopLogging` (organization escape) is a different plot: there the trail is one step on the way out of the organization.

## Engine behaviour observed (not story defects)

- A GuardDuty finding's `description` is the native module's generic sentence. Since 2026-11-29 `service.eventFirstSeen` and `eventLastSeen` are the time of the call the finding describes (`createdAt` is later) and `accessKeyDetails.principalId` of a role session ends with the session name, as in the CloudTrail record. A finding with no single call behind it in the trail (GuardDuty seeing what the stopped trail does not) carries an authored activity time shortly before it.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Appendix A: where the story is offered, and one line per rendered record on every company

Refreshed 2026-11-30. `teamStoryPool` per demo company and difficulty and per Environment of a named organisation;
then the team timeline with the story pinned on each company (seed `verify-cloud-aws-trail-tamper-selectors-stop`), one line per story row as the
native record reads; then the solo twin on rocketstack with its authored times. Times are the session's (T+minutes:seconds from the start of the shift).

```
POOL rocketstack easy: in pool = false; solo in pool = false
POOL rocketstack medium: in pool = true; solo in pool = false
POOL rocketstack hard: in pool = false; solo in pool = false
POOL globallogis easy: in pool = false; solo in pool = false
POOL globallogis medium: in pool = true; solo in pool = false
POOL globallogis hard: in pool = false; solo in pool = false
POOL quantumbank easy: in pool = false; solo in pool = false
POOL quantumbank medium: in pool = true; solo in pool = false
POOL quantumbank hard: in pool = false; solo in pool = false
NAMED ORG env aws medium: in pool = true
NAMED ORG env aws hard: in pool = false
NAMED ORG env azure+aws medium: in pool = true
NAMED ORG env azure+aws hard: in pool = false
NAMED ORG env azure+linux medium: in pool = false
NAMED ORG env azure+linux hard: in pool = false
```

TIMELINE rocketstack medium pinned: 112 feed rows, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00 | T+2:55 | ServiceNow | change_request CHG0064133: CloudTrail cost reduction, build artifacts; window 2026-01-01 07:47:54 to 2026-01-01 08:03:48 |  | |
| r7ta01 | T+3:19 | CloudTrail us-east-1 | GetEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/b.cohen@rocketstack.io ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.220 |
| r7ta02 | T+3:48 | CloudTrail us-east-1 | PutEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/b.cohen@rocketstack.io ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.220 |
| r7ta03 | T+4:16 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 |
| r7ta04 | T+4:45 | CloudTrail us-east-1 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 |
| r7ta05 | T+5:25 | CloudTrail us-east-1 | GetEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 |
| r7ta06 | T+5:50 | CloudTrail us-east-1 | PutEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 |
| r7ta07 | T+6:18 | CloudTrail us-east-1 | StopLogging | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 |
| r7ta08 | T+6:48 | GuardDuty us-east-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 (OVH SAS, Paris, France) |
| r7ta09 | T+7:44 | GuardDuty us-east-1 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 (OVH SAS, Paris, France) |
| r7ta10 | T+8:12 | GuardDuty us-east-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.243 (OVH SAS, Paris, France) |

TIMELINE globallogis medium pinned: 133 feed rows, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00 | T+3:29 | ServiceNow | change_request CHG0064133: CloudTrail cost reduction, build artifacts; window 2026-01-01 07:48:28 to 2026-01-01 08:04:53 |  | |
| r7ta01 | T+3:57 | CloudTrail eu-central-1 | GetEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/p.brandt@globallogis.de ASIAJ4TW9ZB6MEXAMPLE | 192.0.2.240 |
| r7ta02 | T+4:53 | CloudTrail eu-central-1 | PutEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/p.brandt@globallogis.de ASIAJ4TW9ZB6MEXAMPLE | 192.0.2.240 |
| r7ta03 | T+5:24 | CloudTrail eu-central-1 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 |
| r7ta04 | T+5:49 | CloudTrail eu-central-1 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 |
| r7ta05 | T+6:34 | CloudTrail eu-central-1 | GetEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 |
| r7ta06 | T+7:11 | CloudTrail eu-central-1 | PutEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 |
| r7ta07 | T+7:37 | CloudTrail eu-central-1 | StopLogging | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 |
| r7ta08 | T+8:05 | GuardDuty eu-central-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 (OVH SAS, Paris, France) |
| r7ta09 | T+8:59 | GuardDuty eu-central-1 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 (OVH SAS, Paris, France) |
| r7ta10 | T+9:27 | GuardDuty eu-central-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.140 (OVH SAS, Paris, France) |

TIMELINE quantumbank medium pinned: 147 feed rows, 11 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7ta00 | T+3:58 | ServiceNow | change_request CHG0064133: CloudTrail cost reduction, build artifacts; window 2026-01-01 07:48:57 to 2026-01-01 08:05:07 |  | |
| r7ta01 | T+4:40 | CloudTrail eu-central-2 | GetEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/e.steiner@quantumbank.ch ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.240 |
| r7ta02 | T+5:06 | CloudTrail eu-central-2 | PutEventSelectors | AssumedRole assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/e.steiner@quantumbank.ch ASIAJ4TW9ZB6MEXAMPLE | 198.51.100.240 |
| r7ta03 | T+6:30 | CloudTrail eu-central-2 | GetCallerIdentity | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 |
| r7ta04 | T+7:13 | CloudTrail eu-central-2 | DescribeTrails | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 |
| r7ta05 | T+8:08 | CloudTrail eu-central-2 | GetEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 |
| r7ta06 | T+9:01 | CloudTrail eu-central-2 | PutEventSelectors | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 |
| r7ta07 | T+9:43 | CloudTrail eu-central-2 | StopLogging | IAMUser user/svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 |
| r7ta08 | T+10:14 | GuardDuty eu-central-2 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 (OVH SAS, Paris, France) |
| r7ta09 | T+11:40 | GuardDuty eu-central-2 sev 2 | Discovery:S3/AnomalousBehavior (ListObjects) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 (OVH SAS, Paris, France) |
| r7ta10 | T+12:07 | GuardDuty eu-central-2 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | IAMUser svc-log-shipper AKIAC7RN5XQ2LEXAMPLE | 192.0.2.154 (OVH SAS, Paris, France) |

SOLO cloud-aws-trail-tamper-delete on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7tb00 | 2026-11-20 19:00:00 | ServiceNow | change_request CHG0064098: Remove duplicate trail legacy-dev-trail; window 2026-11-20 18:45:00 to 2026-11-20 20:00:00 |  | |
| r7tb01 | 2026-11-20 19:10:00 | CloudTrail us-east-1 | DeleteTrail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/n.shapiro@rocketstack.io ASIAQ9HM3TC7WEXAMPLE | 198.51.100.220 |
| r7tb02 | 2026-11-24 19:40:00 | CloudTrail us-east-1 | GetCallerIdentity | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb03 | 2026-11-24 19:40:30 | CloudTrail us-east-1 | ListBuckets | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb04 | 2026-11-24 19:41:12 | CloudTrail us-east-1 | DescribeTrails | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb05 | 2026-11-24 19:41:36 | CloudTrail us-east-1 | GetTrailStatus | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb06 | 2026-11-24 19:41:54 | CloudTrail us-east-1 | GetEventSelectors | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb07 | 2026-11-24 19:44:00 | CloudTrail us-east-1 | DeleteTrail | AssumedRole assumed-role/AWSReservedSSO_CloudOps_2e7b90d4c6a1f358/j.lee@rocketstack.io ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 |
| r7tb08 | 2026-11-24 19:45:30 | GuardDuty us-east-1 sev 2 | Stealth:IAMUser/CloudTrailLoggingDisabled (DeleteTrail) | AssumedRole AWSReservedSSO_CloudOps_2e7b90d4c6a1f358 ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 (DIGITALOCEAN, LLC, New York, United States) |
| r7tb09 | 2026-11-24 20:11:00 | GuardDuty us-east-1 sev 8 | Exfiltration:S3/AnomalousBehavior (GetObject) | AssumedRole AWSReservedSSO_CloudOps_2e7b90d4c6a1f358 ASIAX2LD8KR5VEXAMPLE | 192.0.2.164 (DIGITALOCEAN, LLC, New York, United States) |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Refreshed 2026-11-30 after the third QA round of the pass-role story: no row carries a console location block (the
place of an outside address is in the GuardDuty finding only), and a look-alike row was added where an operation had
an attack row and no benign row of the same severity. Each block is one feed row of the story: its id, its place and
time in the feed, the product, the severity shown, the expected verdict and technique, the feed's own line, the
console fields, then the native record the row opens to.

### r7ta00 · row 14 · T+2:55 · ServiceNow ITSM · informational · benign 

Feed line: Ticket CHG0064133 (Closed Complete): CloudTrail cost reduction, build artifacts

Console fields: `{"user_email":"s.amir@rocketstack.io"}`

```json
{
 "result": {
  "sys_id": "bf93864591221cb1c635ca182f487e06",
  "number": "CHG0064133",
  "sys_class_name": "change_request",
  "state": "-5",
  "active": "true",
  "short_description": "CloudTrail cost reduction, build artifacts",
  "description": "Take the build-artifacts bucket out of the S3 data event selectors of org-audit-trail: it produces most of the trail's volume and holds no customer data. Management events and the data events of the finance and partner buckets stay as they are. Done by a security engineer in the console. Back-out: put the previous event selectors back.",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "approval": "approved",
  "assignment_group": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user_group/6ff8d7759376baa5c6e903bf85ab0d7d",
   "value": "6ff8d7759376baa5c6e903bf85ab0d7d"
  },
  "type": "normal",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/7ae67facb2368c17f0d1d1449ba3aa5d",
   "value": "7ae67facb2368c17f0d1d1449ba3aa5d"
  },
  "start_date": "2026-01-01 07:47:54",
  "end_date": "2026-01-01 08:03:48",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/7ae67facb2368c17f0d1d1449ba3aa5d",
   "value": "7ae67facb2368c17f0d1d1449ba3aa5d"
  },
  "opened_at": "2025-12-27 08:02:54",
  "sys_created_on": "2025-12-27 08:02:54",
  "sys_created_by": "s.amir",
  "sys_updated_on": "2026-01-01 08:02:54",
  "sys_updated_by": "s.amir",
  "sys_mod_count": "0",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7ta01 · row 16 · T+3:19 · AWS CloudTrail · low · benign 

Feed line: b.cohen called GetEventSelectors

Console fields: `{"src_ip":"198.51.100.220","user_email":"b.cohen@rocketstack.io"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7EDCFF278CCF44CB4:b.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/b.cohen@rocketstack.io",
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
    "creationDate": "2026-01-01T05:25:36Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:19Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "GetEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "trailName": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "67fc4575-fb4d-4c24-8740-dea45ec35c18",
 "eventID": "a5f35bea-293a-4dab-8acb-c342c96b089a",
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
```

### r7ta02 · row 18 · T+3:48 · AWS CloudTrail · high · benign 

Feed line: Security audit log cleared

Console fields: `{"src_ip":"198.51.100.220","user_email":"b.cohen@rocketstack.io"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7EDCFF278CCF44CB4:b.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_SecurityEngineer_8c2f6a04e1d97b35/b.cohen@rocketstack.io",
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
    "creationDate": "2026-01-01T05:25:36Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:48Z",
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
 "requestID": "8bd16f5a-2d3a-43f0-aecf-6e11423dfd04",
 "eventID": "e9543de0-df4f-49de-9b78-86dc27ff07d5",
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
```

### r7ta03 · row 20 · T+4:16 · AWS CloudTrail · low · tp T1078.004

Feed line: svc-log-shipper called GetCallerIdentity

Console fields: `{"src_ip":"192.0.2.243","user_email":"svc-log-shipper@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:04:16Z",
 "eventSource": "sts.amazonaws.com",
 "eventName": "GetCallerIdentity",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.243",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "2a0b8c06-acd0-4785-aa22-4cb47c352d3c",
 "eventID": "b28813e6-61aa-4835-a850-563465f3fd4a",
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
```

### r7ta04 · row 22 · T+4:45 · AWS CloudTrail · low · tp T1580

Feed line: svc-log-shipper called DescribeTrails

Console fields: `{"src_ip":"192.0.2.243","user_email":"svc-log-shipper@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:04:44Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "DescribeTrails",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.243",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": null,
 "responseElements": null,
 "requestID": "a54b00c3-0abb-4126-906e-637345392820",
 "eventID": "c2872159-68aa-4987-9363-cb3e5ed93048",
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
```

### r7ta05 · row 25 · T+5:25 · AWS CloudTrail · low · tp T1580

Feed line: svc-log-shipper called GetEventSelectors

Console fields: `{"src_ip":"192.0.2.243","user_email":"svc-log-shipper@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:05:24Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "GetEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.243",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "trailName": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "a94bc364-9f3a-4c5b-b076-c4d08125ac45",
 "eventID": "4b2d3ac1-99e1-480b-9ce4-ad3a17cb8dc8",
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
```

### r7ta06 · row 27 · T+5:50 · AWS CloudTrail · high · tp T1685.002

Feed line: Security audit log cleared

Console fields: `{"src_ip":"192.0.2.243","user_email":"svc-log-shipper@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:05:50Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "PutEventSelectors",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.243",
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
 "requestID": "df4b07e2-218f-4a8d-abf9-2f67c8e82e62",
 "eventID": "59eef16b-d20e-4d30-bb8f-731f0a3c052d",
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
```

### r7ta07 · row 29 · T+6:18 · AWS CloudTrail · high · tp T1685.002

Feed line: Security audit log cleared

Console fields: `{"src_ip":"192.0.2.243","user_email":"svc-log-shipper@rocketstack.io"}`

```json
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
 "eventTime": "2026-01-01T08:06:17Z",
 "eventSource": "cloudtrail.amazonaws.com",
 "eventName": "StopLogging",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "192.0.2.243",
 "userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#6.5.0 md/arch#x86_64 lang/python#3.11.10 cfg/retry-mode#legacy Botocore/1.35.44",
 "requestParameters": {
  "name": "org-audit-trail"
 },
 "responseElements": null,
 "requestID": "e7b09361-c1ab-4494-9ddd-a37d7ce30ffa",
 "eventID": "f01f96cd-88e6-4b36-ace8-0b62ed023ee2",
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
```

### r7ta08 · row 31 · T+6:48 · AWS GuardDuty · low · tp T1685.002

Feed line: Alert: Stealth:IAMUser/CloudTrailLoggingDisabled

Console fields: `{"src_ip":"192.0.2.243","mitre_technique":"T1685.002","mitre_tactic":"Defense Impairment","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "6e31ebd1d90493c674a871fd71d82401",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/6e31ebd1d90493c674a871fd71d82401",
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
     "ipAddressV4": "192.0.2.243",
     "organization": {
      "asn": "16276",
      "asnOrg": "OVH SAS",
      "isp": "OVH SAS",
      "org": "OVH SAS"
     },
     "country": {
      "countryName": "France",
      "countryCode": "FR"
     },
     "city": {
      "cityName": "Paris"
     },
     "geoLocation": {
      "lat": 48.8534,
      "lon": 2.3488
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:06:17.989Z",
  "eventLastSeen": "2026-01-01T08:06:17.989Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:06:48.195Z",
 "updatedAt": "2026-01-01T08:06:48.195Z",
 "title": "AWS CloudTrail logging was disabled.",
 "description": "An IAM principal in your AWS environment is involved in activity GuardDuty classifies as Stealth (cloud trail logging disabled)."
}
```

### r7ta09 · row 35 · T+7:44 · AWS GuardDuty · low · tp T1619

Feed line: Alert: Discovery:S3/AnomalousBehavior

Console fields: `{"src_ip":"192.0.2.243","mitre_technique":"T1619","mitre_tactic":"Discovery","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "cb2c8e8377aa1a6e5ea5ceb4ba749bfa",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/cb2c8e8377aa1a6e5ea5ceb4ba749bfa",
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
     "ipAddressV4": "192.0.2.243",
     "organization": {
      "asn": "16276",
      "asnOrg": "OVH SAS",
      "isp": "OVH SAS",
      "org": "OVH SAS"
     },
     "country": {
      "countryName": "France",
      "countryCode": "FR"
     },
     "city": {
      "cityName": "Paris"
     },
     "geoLocation": {
      "lat": 48.8534,
      "lon": 2.3488
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:07:38.710Z",
  "eventLastSeen": "2026-01-01T08:07:38.710Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:07:43.762Z",
 "updatedAt": "2026-01-01T08:07:43.762Z",
 "title": "An API commonly used to discover S3 objects was invoked in an anomalous way.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Discovery (anomalous behavior)."
}
```

### r7ta10 · row 38 · T+8:12 · AWS GuardDuty · high · tp T1530

Feed line: Alert: Exfiltration:S3/AnomalousBehavior

Console fields: `{"src_ip":"192.0.2.243","mitre_technique":"T1530","mitre_tactic":"Collection","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "792620d112bf011c7134ecd57eb2cd0e",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/792620d112bf011c7134ecd57eb2cd0e",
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
     "ipAddressV4": "192.0.2.243",
     "organization": {
      "asn": "16276",
      "asnOrg": "OVH SAS",
      "isp": "OVH SAS",
      "org": "OVH SAS"
     },
     "country": {
      "countryName": "France",
      "countryCode": "FR"
     },
     "city": {
      "cityName": "Paris"
     },
     "geoLocation": {
      "lat": 48.8534,
      "lon": 2.3488
     }
    }
   }
  },
  "resourceRole": "TARGET",
  "eventFirstSeen": "2026-01-01T08:08:06.939Z",
  "eventLastSeen": "2026-01-01T08:08:06.939Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:08:12.287Z",
 "updatedAt": "2026-01-01T08:08:12.287Z",
 "title": "An IAM entity invoked an S3 API in a suspicious way.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Exfiltration (anomalous behavior)."
}
```


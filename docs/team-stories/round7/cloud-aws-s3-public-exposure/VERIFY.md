# S3 bucket exposure: verification

Stories: `cloud-aws-s3-public-exposure-bucket-policy` (team, foundation) and `cloud-aws-s3-public-exposure-acl` (solo).

## Level 1: each log on its own

Every row has an entry in `evidence.json` (`rows[]`) naming the document that shows the operation and the fields checked. What could not be verified is under `unverified` there and was left out of the rows unless it says otherwise.

| Record | Real and spelled so | Would this source record it | Fields and values |
|---|---|---|---|
| `DeleteBucketPublicAccessBlock` | yes, the CloudTrail event name (S11) | management event (S1) | `bucketName`, the empty `publicAccessBlock` marker, `Host`; no response |
| `PutBucketPolicy` | yes (S9) | management event | the document as an object under `bucketPolicy`, the empty `policy` marker; no response |
| `PutBucketAcl` | yes (S10) | management event | the empty `acl` marker and `x-amz-acl` with a canned value from the API's list (S6) |
| `ListObjects`, `GetObject` with no credentials | yes | **only with S3 data events on** (S1): `managementEvent` false, `eventCategory` Data | `userIdentity.accountId` `anonymous` (S2), no access key, no signature metadata, `bytesTransferredOut`, `resources[]` |
| GuardDuty `Policy:S3/BucketBlockPublicAccessDisabled` | current type (S3) | from management events | severity 2 (Low), resource `S3Bucket` |
| GuardDuty `Policy:S3/BucketAnonymousAccessGranted` | current type (S3) | from management events; raised for policy or ACL changes | severity 8 (High) |

## Level 2: the logs as a story (team)

**First sign, and is the look-alike a trap?** The High finding on the exports bucket. The look-alike is strong: the website bucket had the same two calls, also `Principal: *`, days earlier, with an approved change. A Tier-1 who has learned "public website bucket is fine" must notice that this is another bucket, opened by a person from the console, with no change.

**Can every step be proven, do the pivots match?** Yes, asserted on all three companies: the bucket that loses Block Public Access is the bucket that gets the policy, the same session key does both, both findings name that bucket and that key, and every read is a data event on that bucket, with no credentials, after the policy, from an address that is not the engineer's.

**Is the order possible?** Yes. The guardrail goes first (Block Public Access is enforced whatever the policy says, S5), then the policy, then the reads. As authored the first read comes about 95 minutes after the policy and the second reader more than an hour later, which fits discovery by scanners.

**Contradictions found and fixed.** One: the reads with no credentials carried `SignatureVersion: SigV4` and `AuthenticationMethod: AuthHeader`, added by the native module to every S3 record. An unsigned request cannot have them. The module now omits them for anonymous requests (`aws_cloudtrail.ts`), and the round test asserts it. None remaining: one bucket, one key, home region on every record.

**A step claimed with no row?** No. The engineer's motive ("for a partner") is in STORY.md only; the rows show the calls. The policy statement id `PartnerPickup` is the only hint in a row, and it is a value a person would type.

**Would the product raise these alerts, with this wording?** The two Policy findings are rule-like, not behavioural: GuardDuty raises them when Block Public Access is disabled on a bucket and when a policy or ACL change makes a bucket public (S3). Titles are the finding types' statements from the AWS page; that the `title` field carries exactly that sentence is not verified. No S3 exfiltration finding is authored for the anonymous reads: those need S3 Protection and a behavioural baseline, and the story does not depend on them.

## Level 2: the solo twin

A stolen job key, the ACL path. Look-alike: the same job setting `private` from its own server (same call, same shape, other canned value and source). Proof and order are asserted the same way. One point to know: a canned ACL only takes effect on a bucket whose ACLs are enabled; the look-alike row shows this bucket's ACL is in use, and the ownership-controls call is not shown (unverified, left out).

## Engine behaviour observed (not story defects)

- A GuardDuty finding's `description` is the native module's generic sentence. Since 2026-11-29 `service.eventFirstSeen` and `eventLastSeen` are the time of the call the finding describes (`createdAt` is later) and `accessKeyDetails.principalId` of a role session ends with the session name, as in the CloudTrail record. A finding with no single call behind it in the trail (GuardDuty seeing what the stopped trail does not) carries an authored activity time shortly before it.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Row added 2026-11-30 (tell check)

The tell check (src/lib/qa/teamStoryTells.test.ts) found the outside `GetObject` rows at high with no benign row of
the same call at that level in the story (the companies' own feeds show it as informational and medium). Added
r7sa12, level 1: an S3 data event in the same form as the story's other reads (S1, S2, S13): `GetObject`, account
id anonymous, no signature metadata, `bytesTransferredOut`, `resources[]`, on the asset bucket. Level 2: the
bucket is the one the approved change made public, the object is a script of the site, the client is a browser; it
comes after the change and before the engineer opens the exports bucket. The round test asserts that the only data
event outside the exports bucket is this one.

## Appendix A: where the story is offered, and one line per rendered record on every company

Refreshed 2026-11-30. `teamStoryPool` per demo company and difficulty and per Environment of a named organisation;
then the team timeline with the story pinned on each company (seed `verify-cloud-aws-s3-public-exposure-bucket-policy`), one line per story row as the
native record reads; then the solo twin on rocketstack with its authored times. Times are the session's (T+minutes:seconds from the start of the shift).

```
POOL rocketstack easy: in pool = true; solo in pool = false
POOL rocketstack medium: in pool = true; solo in pool = false
POOL rocketstack hard: in pool = false; solo in pool = false
POOL globallogis easy: in pool = true; solo in pool = false
POOL globallogis medium: in pool = true; solo in pool = false
POOL globallogis hard: in pool = false; solo in pool = false
POOL quantumbank easy: in pool = true; solo in pool = false
POOL quantumbank medium: in pool = true; solo in pool = false
POOL quantumbank hard: in pool = false; solo in pool = false
NAMED ORG env aws medium: in pool = true
NAMED ORG env aws hard: in pool = false
NAMED ORG env azure+aws medium: in pool = true
NAMED ORG env azure+aws hard: in pool = false
NAMED ORG env azure+linux medium: in pool = false
NAMED ORG env azure+linux hard: in pool = false
```

TIMELINE rocketstack easy pinned: 75 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00 | T+2:08 | ServiceNow | change_request CHG0064120: New public site: asset bucket goes live; window 2026-01-01 07:47:08 to 2026-01-01 08:02:40 |  | |
| r7sa01 | T+2:23 | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 172.16.10.13 |
| r7sa02 | T+2:39 | CloudTrail us-east-1 | PutBucketPolicy rocketstack-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 172.16.10.13 |
| r7sa12 | T+3:24 | CloudTrail us-east-1 | GetObject assets/app.4c1f7e2a.js | Anonymous anonymous | 203.0.113.77 |
| r7sa03 | T+3:41 | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/b.cohen@rocketstack.io ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 |
| r7sa04 | T+3:56 | GuardDuty us-east-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 (HOT-NET INTERNET SERVICES LTD., Tel Aviv, Israel) |
| r7sa05 | T+4:12 | CloudTrail us-east-1 | PutBucketPolicy rocketstack-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/b.cohen@rocketstack.io ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 |
| r7sa06 | T+4:27 | GuardDuty us-east-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 (HOT-NET INTERNET SERVICES LTD., Tel Aviv, Israel) |
| r7sa07 | T+4:43 | CloudTrail us-east-1 | ListObjects rocketstack-partner-exports | Anonymous anonymous | 198.51.100.160 |
| r7sa08 | T+5:14 | CloudTrail us-east-1 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 198.51.100.160 |
| r7sa09 | T+5:31 | CloudTrail us-east-1 | GetObject 2026/11/partner-a/invoices_q3.csv | Anonymous anonymous | 198.51.100.160 |
| r7sa10 | T+5:48 | CloudTrail us-east-1 | GetObject 2026/10/partner-b/contracts_signed.zip | Anonymous anonymous | 198.51.100.160 |
| r7sa11 | T+6:03 | CloudTrail us-east-1 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 203.0.113.122 |

TIMELINE globallogis easy pinned: 99 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00 | T+2:40 | ServiceNow | change_request CHG0064120: New public site: asset bucket goes live; window 2026-01-01 07:47:39 to 2026-01-01 08:03:42 |  | |
| r7sa01 | T+3:10 | CloudTrail eu-central-1 | DeleteBucketPublicAccessBlock globallogis-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.50.10.13 |
| r7sa02 | T+3:42 | CloudTrail eu-central-1 | PutBucketPolicy globallogis-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.50.10.13 |
| r7sa12 | T+3:59 | CloudTrail eu-central-1 | GetObject assets/app.4c1f7e2a.js | Anonymous anonymous | 203.0.113.77 |
| r7sa03 | T+4:49 | CloudTrail eu-central-1 | DeleteBucketPublicAccessBlock globallogis-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/k.bauer@globallogis.de ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 |
| r7sa04 | T+5:22 | GuardDuty eu-central-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 (HETZNER ONLINE GMBH, Frankfurt am Main, Germany) |
| r7sa05 | T+5:53 | CloudTrail eu-central-1 | PutBucketPolicy globallogis-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/k.bauer@globallogis.de ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 |
| r7sa06 | T+6:07 | GuardDuty eu-central-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 (HETZNER ONLINE GMBH, Frankfurt am Main, Germany) |
| r7sa07 | T+6:41 | CloudTrail eu-central-1 | ListObjects globallogis-partner-exports | Anonymous anonymous | 198.51.100.131 |
| r7sa08 | T+7:29 | CloudTrail eu-central-1 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 198.51.100.131 |
| r7sa09 | T+8:16 | CloudTrail eu-central-1 | GetObject 2026/11/partner-a/invoices_q3.csv | Anonymous anonymous | 198.51.100.131 |
| r7sa10 | T+8:33 | CloudTrail eu-central-1 | GetObject 2026/10/partner-b/contracts_signed.zip | Anonymous anonymous | 198.51.100.131 |
| r7sa11 | T+9:06 | CloudTrail eu-central-1 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 203.0.113.124 |

TIMELINE quantumbank easy pinned: 99 feed rows, 13 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00 | T+3:07 | ServiceNow | change_request CHG0064120: New public site: asset bucket goes live; window 2026-01-01 07:48:07 to 2026-01-01 08:03:59 |  | |
| r7sa01 | T+3:39 | CloudTrail eu-central-2 | DeleteBucketPublicAccessBlock quantumbank-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.100.1.13 |
| r7sa02 | T+3:56 | CloudTrail eu-central-2 | PutBucketPolicy quantumbank-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.100.1.13 |
| r7sa12 | T+4:46 | CloudTrail eu-central-2 | GetObject assets/app.4c1f7e2a.js | Anonymous anonymous | 203.0.113.77 |
| r7sa03 | T+5:17 | CloudTrail eu-central-2 | DeleteBucketPublicAccessBlock quantumbank-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/r.keller@quantumbank.ch ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 |
| r7sa04 | T+5:35 | GuardDuty eu-central-2 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 (SWISSCOM (SCHWEIZ) AG, Zurich, Switzerland) |
| r7sa05 | T+6:05 | CloudTrail eu-central-2 | PutBucketPolicy quantumbank-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/r.keller@quantumbank.ch ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 |
| r7sa06 | T+6:38 | GuardDuty eu-central-2 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 (SWISSCOM (SCHWEIZ) AG, Zurich, Switzerland) |
| r7sa07 | T+6:55 | CloudTrail eu-central-2 | ListObjects quantumbank-partner-exports | Anonymous anonymous | 198.51.100.189 |
| r7sa08 | T+7:28 | CloudTrail eu-central-2 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 198.51.100.189 |
| r7sa09 | T+8:00 | CloudTrail eu-central-2 | GetObject 2026/11/partner-a/invoices_q3.csv | Anonymous anonymous | 198.51.100.189 |
| r7sa10 | T+8:17 | CloudTrail eu-central-2 | GetObject 2026/10/partner-b/contracts_signed.zip | Anonymous anonymous | 198.51.100.189 |
| r7sa11 | T+9:05 | CloudTrail eu-central-2 | GetObject 2026/11/partner-a/customers_full.csv | Anonymous anonymous | 203.0.113.122 |

SOLO cloud-aws-s3-public-exposure-acl on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sb00 | 2026-11-24 16:25:00 | CloudTrail us-east-1 | PutBucketAcl rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 172.16.10.21 |
| r7sb01 | 2026-11-25 04:05:00 | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 |
| r7sb02 | 2026-11-25 04:05:30 | CloudTrail us-east-1 | ListBuckets | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 |
| r7sb03 | 2026-11-25 04:07:00 | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 |
| r7sb04 | 2026-11-25 04:08:30 | GuardDuty us-east-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | IAMUser svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 (DATACAMP LIMITED, Warsaw, Poland) |
| r7sb05 | 2026-11-25 04:09:00 | CloudTrail us-east-1 | PutBucketAcl rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 |
| r7sb06 | 2026-11-25 04:10:30 | GuardDuty us-east-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketAcl) | IAMUser svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.176 (DATACAMP LIMITED, Warsaw, Poland) |
| r7sb07 | 2026-11-25 04:14:00 | CloudTrail us-east-1 | ListObjects rocketstack-media-originals | Anonymous anonymous | 203.0.113.123 |
| r7sb08 | 2026-11-25 04:14:30 | CloudTrail us-east-1 | GetObject masters/2026/launch_film_master.mov | Anonymous anonymous | 203.0.113.123 |
| r7sb09 | 2026-11-25 04:19:00 | CloudTrail us-east-1 | GetObject masters/2026/product_shoot_raw.zip | Anonymous anonymous | 203.0.113.123 |
| r7sb10 | 2026-11-25 04:22:00 | CloudTrail us-east-1 | GetObject contracts/talent_releases_2026.pdf | Anonymous anonymous | 203.0.113.123 |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Refreshed 2026-11-30 after the third QA round of the pass-role story: no row carries a console location block (the
place of an outside address is in the GuardDuty finding only), and a look-alike row was added where an operation had
an attack row and no benign row of the same severity. Each block is one feed row of the story: its id, its place and
time in the feed, the product, the severity shown, the expected verdict and technique, the feed's own line, the
console fields, then the native record the row opens to.

### r7sa00 · row 9 · T+2:08 · ServiceNow ITSM · informational · benign 

Feed line: Ticket CHG0064120 (Closed Complete): New public site: asset bucket goes live

Console fields: `{"user_email":"n.shapiro@rocketstack.io"}`

```json
{
 "result": {
  "sys_id": "60d047ba971fd9bc7ab65ab3f0315521",
  "number": "CHG0064120",
  "sys_class_name": "change_request",
  "state": "-5",
  "active": "true",
  "short_description": "New public site: asset bucket goes live",
  "description": "The asset bucket rocketstack-web-assets serves images, scripts and style sheets of the new public site. Block Public Access is removed from this bucket only and a bucket policy grants s3:GetObject to everyone. Applied by the Terraform pipeline. No other bucket is in scope. Back-out: restore Block Public Access and remove the policy.",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "approval": "approved",
  "assignment_group": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user_group/eebcf90624836abe4488fa0178930aa8",
   "value": "eebcf90624836abe4488fa0178930aa8"
  },
  "type": "normal",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/c2196b6457d267248559b82141ad5e17",
   "value": "c2196b6457d267248559b82141ad5e17"
  },
  "start_date": "2026-01-01 07:47:08",
  "end_date": "2026-01-01 08:02:40",
  "opened_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/c2196b6457d267248559b82141ad5e17",
   "value": "c2196b6457d267248559b82141ad5e17"
  },
  "opened_at": "2025-12-28 08:02:08",
  "sys_created_on": "2025-12-28 08:02:08",
  "sys_created_by": "n.shapiro",
  "sys_updated_on": "2026-01-01 08:02:08",
  "sys_updated_by": "n.shapiro",
  "sys_mod_count": "0",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}
```

### r7sa01 · row 10 · T+2:23 · AWS CloudTrail · medium · benign 

Feed line: terraform-apply (pipeline-9212) called DeleteBucketPublicAccessBlock

Console fields: `{"src_ip":"172.16.10.13"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7B86DA646F154AF7A:pipeline-9212",
  "arn": "arn:aws:sts::677005474693:assumed-role/terraform-apply/pipeline-9212",
  "accountId": "677005474693",
  "accessKeyId": "ASIAL5QT2HN8BEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA7B86DA646F154AF7A",
    "arn": "arn:aws:iam::677005474693:role/terraform-apply",
    "accountId": "677005474693",
    "userName": "terraform-apply"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:09Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:02:22Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "DeleteBucketPublicAccessBlock",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.13",
 "userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2",
 "requestParameters": {
  "bucketName": "rocketstack-web-assets",
  "publicAccessBlock": "",
  "Host": "rocketstack-web-assets.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "51bc47b0-d5c4-44a5-b373-7965bd2a5493",
 "eventID": "bdfb4db4-410f-4ec1-87fa-d7a34b9a09b0",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "additionalEventData": {
  "SignatureVersion": "SigV4",
  "AuthenticationMethod": "AuthHeader"
 },
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "rocketstack-web-assets.s3.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-ccc5982709a21904c",
 "vpcEndpointAccountId": "677005474693"
}
```

### r7sa02 · row 11 · T+2:39 · AWS CloudTrail · medium · benign 

Feed line: terraform-apply (pipeline-9212) called PutBucketPolicy

Console fields: `{"src_ip":"172.16.10.13"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROA7B86DA646F154AF7A:pipeline-9212",
  "arn": "arn:aws:sts::677005474693:assumed-role/terraform-apply/pipeline-9212",
  "accountId": "677005474693",
  "accessKeyId": "ASIAL5QT2HN8BEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROA7B86DA646F154AF7A",
    "arn": "arn:aws:iam::677005474693:role/terraform-apply",
    "accountId": "677005474693",
    "userName": "terraform-apply"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:09Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:02:38Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "PutBucketPolicy",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "172.16.10.13",
 "userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.6 (+https://www.terraform.io) terraform-provider-aws/5.73.0 (+https://registry.terraform.io/providers/hashicorp/aws) m/C aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/iam#1.37.2",
 "requestParameters": {
  "bucketName": "rocketstack-web-assets",
  "bucketPolicy": {
   "Version": "2012-10-17",
   "Statement": [
    {
     "Sid": "PublicSiteAssets",
     "Effect": "Allow",
     "Principal": "*",
     "Action": [
      "s3:GetObject"
     ],
     "Resource": [
      "arn:aws:s3:::rocketstack-web-assets",
      "arn:aws:s3:::rocketstack-web-assets/*"
     ]
    }
   ]
  },
  "policy": "",
  "Host": "rocketstack-web-assets.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "a9034f6f-4b03-4a01-9121-265e237c2b17",
 "eventID": "ee21e427-c538-4da8-9b15-76888d7dd8de",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "additionalEventData": {
  "SignatureVersion": "SigV4",
  "AuthenticationMethod": "AuthHeader"
 },
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "rocketstack-web-assets.s3.us-east-1.amazonaws.com"
 },
 "vpcEndpointId": "vpce-ccc5982709a21904c",
 "vpcEndpointAccountId": "677005474693"
}
```

### r7sa12 · row 14 · T+3:24 · AWS CloudTrail · high · benign 

Feed line: 203.0.113.77 called GetObject on rocketstack-web-assets/assets/app.4c1f7e2a.js

Console fields: `{"src_ip":"203.0.113.77"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:03:23Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "203.0.113.77",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "bucketName": "rocketstack-web-assets",
  "key": "assets/app.4c1f7e2a.js",
  "Host": "rocketstack-web-assets.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "7cc8f51a-f286-42bf-8392-fe5a8902719e",
 "eventID": "5ab7f33c-fdaa-4835-9bc8-8ddafcb40477",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "additionalEventData": {
  "bytesTransferredIn": 0,
  "bytesTransferredOut": 412866
 },
 "resources": [
  {
   "type": "AWS::S3::Object",
   "ARN": "arn:aws:s3:::rocketstack-web-assets/assets/app.4c1f7e2a.js"
  },
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-web-assets"
  }
 ]
}
```

### r7sa03 · row 15 · T+3:41 · AWS CloudTrail · medium · tp T1685

Feed line: b.cohen called DeleteBucketPublicAccessBlock

Console fields: `{"src_ip":"198.51.100.220","user_email":"b.cohen@rocketstack.io"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROAE5BC16529FC21253C:b.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/b.cohen@rocketstack.io",
  "accountId": "677005474693",
  "accessKeyId": "ASIAD3KX7WM9QEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROAE5BC16529FC21253C",
    "arn": "arn:aws:iam::677005474693:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6",
    "accountId": "677005474693",
    "userName": "AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:42Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:03:40Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "DeleteBucketPublicAccessBlock",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "publicAccessBlock": "",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "a7653776-9592-4c5d-af2f-c52d973cdc42",
 "eventID": "4d94b9d3-3c48-46bd-b31b-e579e402c3a0",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "additionalEventData": {
  "SignatureVersion": "SigV4",
  "AuthenticationMethod": "AuthHeader"
 },
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 }
}
```

### r7sa04 · row 16 · T+3:56 · AWS GuardDuty · low · tp T1685

Feed line: Alert: Policy:S3/BucketBlockPublicAccessDisabled

Console fields: `{"src_ip":"198.51.100.220","mitre_technique":"T1685","mitre_tactic":"Defense Impairment","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "2654f4dc1942ef6861bdd6704aef3746",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/2654f4dc1942ef6861bdd6704aef3746",
 "type": "Policy:S3/BucketBlockPublicAccessDisabled",
 "resource": {
  "resourceType": "S3Bucket",
  "s3BucketDetails": [
   {
    "arn": "arn:aws:s3:::rocketstack-partner-exports",
    "name": "rocketstack-partner-exports",
    "type": "Destination",
    "owner": {
     "id": "2e177c92d3d0a6a0fe935f7e09df2afb6c39c64bc635d42cb8c46cb1c4d16e11"
    },
    "publicAccess": {
     "effectivePermission": "PUBLIC"
    }
   }
  ],
  "accessKeyDetails": {
   "accessKeyId": "ASIAD3KX7WM9QEXAMPLE",
   "principalId": "AROAE5BC16529FC21253C:b.cohen@rocketstack.io",
   "userType": "AssumedRole",
   "userName": "AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "DeleteBucketPublicAccessBlock",
    "serviceName": "s3.amazonaws.com",
    "callerType": "Remote IP",
    "affectedResources": {
     "AWS::S3::Bucket": "rocketstack-partner-exports"
    },
    "remoteIpDetails": {
     "ipAddressV4": "198.51.100.220",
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
  "eventFirstSeen": "2026-01-01T08:03:40.818Z",
  "eventLastSeen": "2026-01-01T08:03:40.818Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:03:56.486Z",
 "updatedAt": "2026-01-01T08:03:56.486Z",
 "title": "An IAM entity invoked an API used to disable S3 Block Public Access on a bucket.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Policy (bucket block public access disabled)."
}
```

### r7sa05 · row 17 · T+4:12 · AWS CloudTrail · medium · tp T1530

Feed line: b.cohen called PutBucketPolicy

Console fields: `{"src_ip":"198.51.100.220","user_email":"b.cohen@rocketstack.io"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROAE5BC16529FC21253C:b.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/b.cohen@rocketstack.io",
  "accountId": "677005474693",
  "accessKeyId": "ASIAD3KX7WM9QEXAMPLE",
  "sessionContext": {
   "sessionIssuer": {
    "type": "Role",
    "principalId": "AROAE5BC16529FC21253C",
    "arn": "arn:aws:iam::677005474693:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6",
    "accountId": "677005474693",
    "userName": "AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6"
   },
   "attributes": {
    "creationDate": "2026-01-01T05:34:42Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:04:11Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "PutBucketPolicy",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.220",
 "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "bucketPolicy": {
   "Version": "2012-10-17",
   "Statement": [
    {
     "Sid": "PartnerPickup",
     "Effect": "Allow",
     "Principal": "*",
     "Action": [
      "s3:GetObject",
      "s3:ListBucket"
     ],
     "Resource": [
      "arn:aws:s3:::rocketstack-partner-exports",
      "arn:aws:s3:::rocketstack-partner-exports/*"
     ]
    }
   ]
  },
  "policy": "",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "93266585-c0cc-4d42-9a93-e1ed6319fe54",
 "eventID": "79bfc72d-fddd-4c77-b5f6-db9f434f2922",
 "readOnly": false,
 "eventType": "AwsApiCall",
 "managementEvent": true,
 "recipientAccountId": "677005474693",
 "eventCategory": "Management",
 "additionalEventData": {
  "SignatureVersion": "SigV4",
  "AuthenticationMethod": "AuthHeader"
 },
 "tlsDetails": {
  "tlsVersion": "TLSv1.3",
  "cipherSuite": "TLS_AES_128_GCM_SHA256",
  "clientProvidedHostHeader": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 }
}
```

### r7sa06 · row 18 · T+4:27 · AWS GuardDuty · high · tp T1530

Feed line: Alert: Policy:S3/BucketAnonymousAccessGranted

Console fields: `{"src_ip":"198.51.100.220","mitre_technique":"T1530","mitre_tactic":"Collection","is_detection":true}`

```json
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "132a51f3155e97a7dec0e3baae0e2a26",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/132a51f3155e97a7dec0e3baae0e2a26",
 "type": "Policy:S3/BucketAnonymousAccessGranted",
 "resource": {
  "resourceType": "S3Bucket",
  "s3BucketDetails": [
   {
    "arn": "arn:aws:s3:::rocketstack-partner-exports",
    "name": "rocketstack-partner-exports",
    "type": "Destination",
    "owner": {
     "id": "2e177c92d3d0a6a0fe935f7e09df2afb6c39c64bc635d42cb8c46cb1c4d16e11"
    },
    "publicAccess": {
     "effectivePermission": "PUBLIC"
    }
   }
  ],
  "accessKeyDetails": {
   "accessKeyId": "ASIAD3KX7WM9QEXAMPLE",
   "principalId": "AROAE5BC16529FC21253C:b.cohen@rocketstack.io",
   "userType": "AssumedRole",
   "userName": "AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6"
  }
 },
 "service": {
  "serviceName": "guardduty",
  "detectorId": "a8b307f88684ee50e081851f4fcb4fa3",
  "action": {
   "actionType": "AWS_API_CALL",
   "awsApiCallAction": {
    "api": "PutBucketPolicy",
    "serviceName": "s3.amazonaws.com",
    "callerType": "Remote IP",
    "affectedResources": {
     "AWS::S3::Bucket": "rocketstack-partner-exports"
    },
    "remoteIpDetails": {
     "ipAddressV4": "198.51.100.220",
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
  "eventFirstSeen": "2026-01-01T08:04:11.517Z",
  "eventLastSeen": "2026-01-01T08:04:11.517Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:04:27.239Z",
 "updatedAt": "2026-01-01T08:04:27.239Z",
 "title": "An IAM principal has granted access to an S3 bucket to the internet by changing bucket policies or ACLs.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Policy (bucket anonymous access granted)."
}
```

### r7sa07 · row 19 · T+4:43 · AWS CloudTrail · medium · tp T1619

Feed line: 198.51.100.160 called ListObjects on rocketstack-partner-exports

Console fields: `{"src_ip":"198.51.100.160"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:04:43Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "ListObjects",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.160",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "115b86f5-a5eb-4d19-89d5-e8f80fb03e71",
 "eventID": "db1b5a11-367f-4aef-82c3-307deab5ad93",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "resources": [
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports"
  }
 ]
}
```

### r7sa08 · row 21 · T+5:14 · AWS CloudTrail · high · tp T1530

Feed line: 198.51.100.160 called GetObject on rocketstack-partner-exports/2026/11/partner-a/customers_full.csv

Console fields: `{"src_ip":"198.51.100.160"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:05:13Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.160",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/customers_full.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "5f61e55a-6028-4e1c-a16e-064450eb10e8",
 "eventID": "11546f14-f99c-4736-8021-f2d94e24fdb8",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "additionalEventData": {
  "bytesTransferredIn": 0,
  "bytesTransferredOut": 48213770
 },
 "resources": [
  {
   "type": "AWS::S3::Object",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports/2026/11/partner-a/customers_full.csv"
  },
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports"
  }
 ]
}
```

### r7sa09 · row 22 · T+5:31 · AWS CloudTrail · high · tp T1530

Feed line: 198.51.100.160 called GetObject on rocketstack-partner-exports/2026/11/partner-a/invoices_q3.csv

Console fields: `{"src_ip":"198.51.100.160"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:05:31Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.160",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/invoices_q3.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "f430bff6-c983-494d-a153-3b7ef9303554",
 "eventID": "181dca52-bf2e-4be2-bc8b-2e40d5de91a3",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "additionalEventData": {
  "bytesTransferredIn": 0,
  "bytesTransferredOut": 12604118
 },
 "resources": [
  {
   "type": "AWS::S3::Object",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports/2026/11/partner-a/invoices_q3.csv"
  },
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports"
  }
 ]
}
```

### r7sa10 · row 23 · T+5:48 · AWS CloudTrail · high · tp T1530

Feed line: 198.51.100.160 called GetObject on rocketstack-partner-exports/2026/10/partner-b/contracts_signed.zip

Console fields: `{"src_ip":"198.51.100.160"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:05:47Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.160",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/10/partner-b/contracts_signed.zip",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "84088eac-507f-42ec-9ce8-bf408c916426",
 "eventID": "b1870bb4-42f0-4212-8ba4-d6532f2f3b7f",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "additionalEventData": {
  "bytesTransferredIn": 0,
  "bytesTransferredOut": 96880402
 },
 "resources": [
  {
   "type": "AWS::S3::Object",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports/2026/10/partner-b/contracts_signed.zip"
  },
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports"
  }
 ]
}
```

### r7sa11 · row 24 · T+6:03 · AWS CloudTrail · high · tp T1530

Feed line: 203.0.113.122 called GetObject on rocketstack-partner-exports/2026/11/partner-a/customers_full.csv

Console fields: `{"src_ip":"203.0.113.122"}`

```json
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:06:02Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "203.0.113.122",
 "userAgent": "curl/8.5.0",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/customers_full.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "d4daeb5a-dc6a-47b0-bbcd-c1e9cf896474",
 "eventID": "da2d73b1-1f98-4347-8419-510d4c427bfc",
 "readOnly": true,
 "eventType": "AwsApiCall",
 "managementEvent": false,
 "recipientAccountId": "677005474693",
 "eventCategory": "Data",
 "additionalEventData": {
  "bytesTransferredIn": 0,
  "bytesTransferredOut": 48213770
 },
 "resources": [
  {
   "type": "AWS::S3::Object",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports/2026/11/partner-a/customers_full.csv"
  },
  {
   "accountId": "677005474693",
   "type": "AWS::S3::Bucket",
   "ARN": "arn:aws:s3:::rocketstack-partner-exports"
  }
 ]
}
```


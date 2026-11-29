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

- GuardDuty `service.eventFirstSeen` and `eventLastSeen` equal the finding's own time, `description` is a generic sentence, and for an Identity Center session `accessKeyDetails.principalId` ends with the role name where the session name belongs.
- The team feed re-times the story (order kept, distances not) and replaces authored descriptions with neutral ones.

## Appendix A: where the story is offered, and one line per rendered record on every company

`teamStoryPool` per demo company and difficulty and per Environment of a named organisation, then the team timeline with the story pinned on each company, then the solo twin.

POOL rocketstack: easy=true medium=true hard=false | solo twin in any team pool=false
POOL globallogis: easy=true medium=true hard=false | solo twin in any team pool=false
POOL quantumbank: easy=true medium=true hard=false | solo twin in any team pool=false
NAMED ORG env aws: easy=true medium=true hard=false
NAMED ORG env azure+aws: easy=true medium=true hard=false
NAMED ORG env azure+linux: easy=false medium=false hard=false

TIMELINE rocketstack easy pinned: 87 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00__10 | 2026-01-01 08:02:40 | ServiceNow | change_request CHG0064120 | | |
| r7sa01__16 | 2026-01-01T08:04:15Z | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 172.16.10.13 |
| r7sa02__19 | 2026-01-01T08:05:04Z | CloudTrail us-east-1 | PutBucketPolicy rocketstack-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 172.16.10.13 |
| r7sa03__21 | 2026-01-01T08:05:35Z | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/s.cohen@rocketstack.io ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 |
| r7sa04__23 | 2026-01-01T08:06:05.805Z | GuardDuty us-east-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket rocketstack-partner-exports | 198.51.100.220 |
| r7sa05__27 | 2026-01-01T08:07:09Z | CloudTrail us-east-1 | PutBucketPolicy rocketstack-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/s.cohen@rocketstack.io ASIAD3KX7WM9QEXAMPLE | 198.51.100.220 |
| r7sa06__29 | 2026-01-01T08:07:39.835Z | GuardDuty us-east-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket rocketstack-partner-exports | 198.51.100.220 |
| r7sa07__32 | 2026-01-01T08:08:25Z | CloudTrail us-east-1 data | ListObjects rocketstack-partner-exports | anonymous | 198.51.100.104 |
| r7sa08__34 | 2026-01-01T08:08:57Z | CloudTrail us-east-1 data | GetObject rocketstack-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 198.51.100.104 |
| r7sa09__38 | 2026-01-01T08:09:59Z | CloudTrail us-east-1 data | GetObject rocketstack-partner-exports/2026/11/partner-a/invoices_q3.csv | anonymous | 198.51.100.104 |
| r7sa10__41 | 2026-01-01T08:10:46Z | CloudTrail us-east-1 data | GetObject rocketstack-partner-exports/2026/10/partner-b/contracts_signed.zip | anonymous | 198.51.100.104 |
| r7sa11__43 | 2026-01-01T08:11:16Z | CloudTrail us-east-1 data | GetObject rocketstack-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 203.0.113.218 |

TIMELINE globallogis easy pinned: 112 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00__16 | 2026-01-01 08:04:15 | ServiceNow | change_request CHG0064120 | | |
| r7sa01__19 | 2026-01-01T08:05:03Z | CloudTrail eu-central-1 | DeleteBucketPublicAccessBlock globallogis-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.50.10.13 |
| r7sa02__22 | 2026-01-01T08:05:49Z | CloudTrail eu-central-1 | PutBucketPolicy globallogis-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.50.10.13 |
| r7sa03__24 | 2026-01-01T08:06:21Z | CloudTrail eu-central-1 | DeleteBucketPublicAccessBlock globallogis-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/t.braun@globallogis.de ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 |
| r7sa04__27 | 2026-01-01T08:07:09.376Z | GuardDuty eu-central-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket globallogis-partner-exports | 192.0.2.240 |
| r7sa05__29 | 2026-01-01T08:07:39Z | CloudTrail eu-central-1 | PutBucketPolicy globallogis-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/t.braun@globallogis.de ASIAD3KX7WM9QEXAMPLE | 192.0.2.240 |
| r7sa06__32 | 2026-01-01T08:08:25.494Z | GuardDuty eu-central-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket globallogis-partner-exports | 192.0.2.240 |
| r7sa07__34 | 2026-01-01T08:08:57Z | CloudTrail eu-central-1 data | ListObjects globallogis-partner-exports | anonymous | 198.51.100.247 |
| r7sa08__38 | 2026-01-01T08:10:01Z | CloudTrail eu-central-1 data | GetObject globallogis-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 198.51.100.247 |
| r7sa09__41 | 2026-01-01T08:10:49Z | CloudTrail eu-central-1 data | GetObject globallogis-partner-exports/2026/11/partner-a/invoices_q3.csv | anonymous | 198.51.100.247 |
| r7sa10__45 | 2026-01-01T08:11:58Z | CloudTrail eu-central-1 data | GetObject globallogis-partner-exports/2026/10/partner-b/contracts_signed.zip | anonymous | 198.51.100.247 |
| r7sa11__47 | 2026-01-01T08:12:28Z | CloudTrail eu-central-1 data | GetObject globallogis-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 203.0.113.152 |

TIMELINE quantumbank easy pinned: 124 entries, 12 story rows

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sa00__16 | 2026-01-01 08:04:11 | ServiceNow | change_request CHG0064120 | | |
| r7sa01__20 | 2026-01-01T08:05:16Z | CloudTrail eu-central-2 | DeleteBucketPublicAccessBlock quantumbank-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.100.1.13 |
| r7sa02__27 | 2026-01-01T08:07:04Z | CloudTrail eu-central-2 | PutBucketPolicy quantumbank-web-assets | AssumedRole assumed-role/terraform-apply/pipeline-9212 ASIAL5QT2HN8BEXAMPLE | 10.100.1.13 |
| r7sa03__30 | 2026-01-01T08:07:51Z | CloudTrail eu-central-2 | DeleteBucketPublicAccessBlock quantumbank-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/a.keller@quantumbank.ch ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 |
| r7sa04__34 | 2026-01-01T08:08:55.613Z | GuardDuty eu-central-2 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket quantumbank-partner-exports | 198.51.100.240 |
| r7sa05__38 | 2026-01-01T08:09:57Z | CloudTrail eu-central-2 | PutBucketPolicy quantumbank-partner-exports | AssumedRole assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/a.keller@quantumbank.ch ASIAD3KX7WM9QEXAMPLE | 198.51.100.240 |
| r7sa06__43 | 2026-01-01T08:11:21.321Z | GuardDuty eu-central-2 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketPolicy) | AssumedRole AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6 ASIAD3KX7WM9QEXAMPLE; bucket quantumbank-partner-exports | 198.51.100.240 |
| r7sa07__48 | 2026-01-01T08:12:35Z | CloudTrail eu-central-2 data | ListObjects quantumbank-partner-exports | anonymous | 198.51.100.162 |
| r7sa08__51 | 2026-01-01T08:13:23Z | CloudTrail eu-central-2 data | GetObject quantumbank-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 198.51.100.162 |
| r7sa09__54 | 2026-01-01T08:14:11Z | CloudTrail eu-central-2 data | GetObject quantumbank-partner-exports/2026/11/partner-a/invoices_q3.csv | anonymous | 198.51.100.162 |
| r7sa10__60 | 2026-01-01T08:15:48Z | CloudTrail eu-central-2 data | GetObject quantumbank-partner-exports/2026/10/partner-b/contracts_signed.zip | anonymous | 198.51.100.162 |
| r7sa11__63 | 2026-01-01T08:16:38Z | CloudTrail eu-central-2 data | GetObject quantumbank-partner-exports/2026/11/partner-a/customers_full.csv | anonymous | 203.0.113.200 |

######## SOLO cloud-aws-s3-public-exposure-acl on rocketstack

| Row | Time | Source | Operation | Caller or subject | Address |
|---|---|---|---|---|---|
| r7sb00 | 2026-11-24T16:25:00Z | CloudTrail us-east-1 | PutBucketAcl rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 172.16.10.21 |
| r7sb01 | 2026-11-25T04:05:00Z | CloudTrail us-east-1 | GetCallerIdentity | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.244 |
| r7sb02 | 2026-11-25T04:05:30Z | CloudTrail us-east-1 | ListBuckets | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.244 |
| r7sb03 | 2026-11-25T04:07:00Z | CloudTrail us-east-1 | DeleteBucketPublicAccessBlock rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.244 |
| r7sb04 | 2026-11-25T04:08:30.000Z | GuardDuty us-east-1 sev 2 | Policy:S3/BucketBlockPublicAccessDisabled (DeleteBucketPublicAccessBlock) | IAMUser svc-media-upload AKIAS8MW4KD6PEXAMPLE; bucket rocketstack-media-originals | 192.0.2.244 |
| r7sb05 | 2026-11-25T04:09:00Z | CloudTrail us-east-1 | PutBucketAcl rocketstack-media-originals | IAMUser user/svc-media-upload AKIAS8MW4KD6PEXAMPLE | 192.0.2.244 |
| r7sb06 | 2026-11-25T04:10:30.000Z | GuardDuty us-east-1 sev 8 | Policy:S3/BucketAnonymousAccessGranted (PutBucketAcl) | IAMUser svc-media-upload AKIAS8MW4KD6PEXAMPLE; bucket rocketstack-media-originals | 192.0.2.244 |
| r7sb07 | 2026-11-25T04:14:00Z | CloudTrail us-east-1 data | ListObjects rocketstack-media-originals | anonymous | 203.0.113.250 |
| r7sb08 | 2026-11-25T04:14:30Z | CloudTrail us-east-1 data | GetObject rocketstack-media-originals/masters/2026/launch_film_master.mov | anonymous | 203.0.113.250 |
| r7sb09 | 2026-11-25T04:19:00Z | CloudTrail us-east-1 data | GetObject rocketstack-media-originals/masters/2026/product_shoot_raw.zip | anonymous | 203.0.113.250 |
| r7sb10 | 2026-11-25T04:22:00Z | CloudTrail us-east-1 data | GetObject rocketstack-media-originals/contracts/talent_releases_2026.pdf | anonymous | 203.0.113.250 |

## Appendix B: the team story as the trainee reads it (rocketstack, story pinned)

Each block is one feed row: the feed's own description, then the native record the row opens to.

```
TIMELINE rocketstack easy pinned: 87 entries, 12 story rows

=== r7sa00__10  +161s  ServiceNow ITSM  severity=informational
description: Ticket CHG0064120 (Closed Complete): Website assets bucket rocketstack-web-assets: public read for the new site (Terraform, bucket policy)
servicenow/change_request
{
 "result": {
  "sys_id": "60d047ba971fd9bc7ab65ab3f0315521",
  "number": "CHG0064120",
  "sys_class_name": "change_request",
  "state": "-5",
  "active": "true",
  "short_description": "Website assets bucket rocketstack-web-assets: public read for the new site (Terraform, bucket policy)",
  "priority": "5",
  "impact": "3",
  "urgency": "3",
  "risk": "4",
  "requested_by": {
   "link": "https://rocketstack.service-now.com/api/now/table/sys_user/c2196b6457d267248559b82141ad5e17",
   "value": "c2196b6457d267248559b82141ad5e17"
  },
  "opened_at": "2026-01-01 08:02:40",
  "sys_created_on": "2026-01-01 08:02:40",
  "sys_updated_on": "2026-01-01 08:02:40",
  "sys_updated_by": "system",
  "sys_mod_count": "0",
  "close_code": "",
  "close_notes": "",
  "work_notes": "",
  "comments": ""
 }
}

=== r7sa01__16  +255s  AWS CloudTrail  severity=medium
description: 172.16.10.13 called DeleteBucketPublicAccessBlock
aws_cloudtrail/AwsApiCall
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
 "eventTime": "2026-01-01T08:04:15Z",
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
 "requestID": "29831399-559f-44c2-bffc-1bbfd0495b49",
 "eventID": "3a6352d7-fa1b-435b-8670-4e5e15cb01f7",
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

=== r7sa02__19  +304s  AWS CloudTrail  severity=medium
description: 172.16.10.13 called PutBucketPolicy
aws_cloudtrail/AwsApiCall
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
 "eventTime": "2026-01-01T08:05:04Z",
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
 "requestID": "daf6b764-9897-4ded-93ea-b8605a9c3c3a",
 "eventID": "7c3d5c8b-d5a3-4d2a-a230-66e06d7fa8a0",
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

=== r7sa03__21  +335s  AWS CloudTrail  severity=medium
description: s.cohen called DeleteBucketPublicAccessBlock
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROAE5BC16529FC21253C:s.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/s.cohen@rocketstack.io",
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
    "creationDate": "2026-01-01T05:40:44Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:05:35Z",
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
 "requestID": "888c52a1-e74f-4f93-83da-b62d2474190d",
 "eventID": "f74dffb1-15a6-4e08-98ae-cee76ac8a7c3",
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

=== r7sa04__23  +366s  AWS GuardDuty  severity=low
description: Alert: Policy:S3/BucketBlockPublicAccessDisabled
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "113f79a4530e399983c2f2a33f71b040",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/113f79a4530e399983c2f2a33f71b040",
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
   "principalId": "AROAE5BC16529FC21253C:AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6",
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
     "ipAddressV4": "198.51.100.220"
    }
   }
  },
  "resourceRole": "TARGET",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:06:05.805Z",
  "eventLastSeen": "2026-01-01T08:06:05.805Z",
  "archived": false,
  "count": 1
 },
 "severity": 2,
 "createdAt": "2026-01-01T08:06:05.805Z",
 "updatedAt": "2026-01-01T08:06:05.805Z",
 "title": "An IAM entity invoked an API used to disable S3 Block Public Access on a bucket.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Policy (bucket block public access disabled)."
}

=== r7sa05__27  +429s  AWS CloudTrail  severity=medium
description: s.cohen called PutBucketPolicy
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "AssumedRole",
  "principalId": "AROAE5BC16529FC21253C:s.cohen@rocketstack.io",
  "arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6/s.cohen@rocketstack.io",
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
    "creationDate": "2026-01-01T05:40:44Z",
    "mfaAuthenticated": "false"
   }
  }
 },
 "eventTime": "2026-01-01T08:07:09Z",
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
 "requestID": "ad0438b1-a86d-4840-b620-800c7a8cdcd5",
 "eventID": "8cdded93-a90d-4f84-86ad-1ded3ac9e89b",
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

=== r7sa06__29  +460s  AWS GuardDuty  severity=high
description: Alert: Policy:S3/BucketAnonymousAccessGranted
aws_guardduty/Finding
{
 "schemaVersion": "2.0",
 "accountId": "677005474693",
 "region": "us-east-1",
 "partition": "aws",
 "id": "203fff174d3d398598d4ae8280745248",
 "arn": "arn:aws:guardduty:us-east-1:677005474693:detector/a8b307f88684ee50e081851f4fcb4fa3/finding/203fff174d3d398598d4ae8280745248",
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
   "principalId": "AROAE5BC16529FC21253C:AWSReservedSSO_DataEngineer_5a91c3e7d0b248f6",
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
     "ipAddressV4": "198.51.100.220"
    }
   }
  },
  "resourceRole": "TARGET",
  "additionalInfo": {},
  "evidence": null,
  "eventFirstSeen": "2026-01-01T08:07:39.835Z",
  "eventLastSeen": "2026-01-01T08:07:39.835Z",
  "archived": false,
  "count": 1
 },
 "severity": 8,
 "createdAt": "2026-01-01T08:07:39.835Z",
 "updatedAt": "2026-01-01T08:07:39.835Z",
 "title": "An IAM principal has granted access to an S3 bucket to the internet by changing bucket policies or ACLs.",
 "description": "An S3 bucket in your AWS environment is involved in activity GuardDuty classifies as Policy (bucket anonymous access granted)."
}

=== r7sa07__32  +506s  AWS CloudTrail  severity=medium
description: 198.51.100.104 called ListObjects on rocketstack-partner-exports
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:08:25Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "ListObjects",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.104",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "b8813bae-8fd3-4008-95df-49690f712874",
 "eventID": "8a6dff72-4152-46b4-a3eb-5c9577ee0548",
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

=== r7sa08__34  +538s  AWS CloudTrail  severity=high
description: 198.51.100.104 called GetObject on rocketstack-partner-exports/2026/11/partner-a/customers_full.csv
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:08:57Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.104",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/customers_full.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "9bf32e1f-ec3b-4401-9b69-aeed88bc635f",
 "eventID": "e294590d-c946-477f-aa85-2e37ffcc2358",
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

=== r7sa09__38  +600s  AWS CloudTrail  severity=high
description: 198.51.100.104 called GetObject on rocketstack-partner-exports/2026/11/partner-a/invoices_q3.csv
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:09:59Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.104",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/invoices_q3.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "8e677376-2f05-4a10-bddb-f2bcfdbeee96",
 "eventID": "153ac6c7-151f-46f6-b843-a14489788b2c",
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

=== r7sa10__41  +646s  AWS CloudTrail  severity=high
description: 198.51.100.104 called GetObject on rocketstack-partner-exports/2026/10/partner-b/contracts_signed.zip
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:10:46Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "198.51.100.104",
 "userAgent": "python-requests/2.32.3",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/10/partner-b/contracts_signed.zip",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "f77de8f5-796f-48f0-822b-6999b61887d2",
 "eventID": "b0ff7c8c-583b-4485-8144-b9c4bf88cff2",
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

=== r7sa11__43  +677s  AWS CloudTrail  severity=high
description: 203.0.113.218 called GetObject on rocketstack-partner-exports/2026/11/partner-a/customers_full.csv
aws_cloudtrail/AwsApiCall
{
 "eventVersion": "1.11",
 "userIdentity": {
  "type": "Anonymous",
  "accountId": "anonymous",
  "arn": "anonymous"
 },
 "eventTime": "2026-01-01T08:11:16Z",
 "eventSource": "s3.amazonaws.com",
 "eventName": "GetObject",
 "awsRegion": "us-east-1",
 "sourceIPAddress": "203.0.113.218",
 "userAgent": "curl/8.5.0",
 "requestParameters": {
  "bucketName": "rocketstack-partner-exports",
  "key": "2026/11/partner-a/customers_full.csv",
  "Host": "rocketstack-partner-exports.s3.us-east-1.amazonaws.com"
 },
 "responseElements": null,
 "requestID": "3563afd9-49c3-46dc-b958-a4f8034a318c",
 "eventID": "6a43c3c5-9493-45d3-8fba-ab8a3de387fd",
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

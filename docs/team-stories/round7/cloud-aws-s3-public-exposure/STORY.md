# S3 bucket exposure: story brief

Family `cloud-aws-s3-public-exposure`. Code: `src/app/(app)/dashboard/cloud-stories/round7-aws.ts`. Sources S1 ... are in `evidence.json`.

## 0. Plan for this use case

- **Coverage in the team pool before this change:** partly. S3 appears only as SSE-C extortion and as a snapshot share. No team story is about a bucket made public and read from outside.
- **Premise that differs:** nobody steals anything in the team variant. An engineer opens a bucket to the internet to hand files to a partner, and strangers find it. The analyst has to work out who opened it, whether it was approved, and what was read.
- **Family id, complexity, companies:** `cloud-aws-s3-public-exposure`; team variant **foundation** (a short, clear chain for a first shift); rocketstack, globallogis, quantumbank.
- **Data sources:** CloudTrail (emitter and native module exist, card `cloud-aws-cloudtrail.md`), GuardDuty (same emitter file, module and card exist), ServiceNow. No module had to be built.
- **How the team reaches it:** demo companies rocketstack, globallogis and quantumbank on easy and medium. A named organisation only when its Environment includes AWS, on easy and medium (checked with `teamStoryPool`; not offered with the default Azure and Linux Environment).

| Variant | Story id | Mode | Complexity |
|---|---|---|---|
| Team Training | `cloud-aws-s3-public-exposure-bucket-policy` | team | foundation |
| Single player twin | `cloud-aws-s3-public-exposure-acl` | solo | core |

## 1. Premise (team)

A data engineer has to give a partner a set of export files today. Instead of presigned links, the engineer removes
Block Public Access from the `partner-exports` bucket and puts a bucket policy on it that lets anyone list and read it.
About an hour and a half later an address nobody knows lists the bucket and downloads three files; a second address
reads one of them again. There is no attacker inside the account: the exposure is a person's shortcut, and the people
who read the data never authenticate.

## 2. Kill chain (team)

| # | Row | What happens | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7sa03 | The guardrail is removed | T1685 Disable or Modify Tools (Defense Impairment) | CloudTrail, `s3.amazonaws.com`, management | `DeleteBucketPublicAccessBlock` | AssumedRole `AWSReservedSSO_DataEngineer_.../<person>`, console session | the office | Block Public Access is gone from a data bucket, by a person, from the office |
| 2 | r7sa04 | (detection) | T1685 | GuardDuty | `Policy:S3/BucketBlockPublicAccessDisabled`, Low | key of that session, bucket named | the office | First alert. On its own it does not mean the bucket is public (S3) |
| 3 | r7sa05 | The bucket is opened | T1530 Data from Cloud Storage (Collection) | CloudTrail, S3, management | `PutBucketPolicy` | same session | the office | `bucketPolicy.Statement[0]`: Allow, Principal `*`, `s3:GetObject` and `s3:ListBucket` |
| 4 | r7sa06 | (detection) | T1530 | GuardDuty | `Policy:S3/BucketAnonymousAccessGranted`, High | same key, same bucket | the office | The bucket is reachable from the internet |
| 5 | r7sa07 | The bucket is listed | T1619 Cloud Storage Object Discovery (Discovery) | CloudTrail, S3, **data event** | `ListObjects` | `userIdentity.accountId` `anonymous` | 198.51.100.71 | Someone without credentials enumerated the bucket |
| 6-8 | r7sa08, r7sa09, r7sa10 | Three files are downloaded | T1530 (Collection) | CloudTrail, S3, data event | `GetObject` | anonymous | 198.51.100.71 | Object key and `bytesTransferredOut` for each |
| 9 | r7sa11 | One file is read again from elsewhere | T1530 | CloudTrail, S3, data event | `GetObject` | anonymous | 203.0.113.72 | More than one outside party has the data |

Rows per data source (team, 13): CloudTrail 10 (4 management, 6 data; 7 story rows and 3 look-alike), GuardDuty 2, ServiceNow 1.

Added 2026-11-30 (tell check, one operation one severity): r7sa12, a third look-alike. A visitor's browser reads a
script of the public site, `assets/app.4c1f7e2a.js`, from the asset bucket that the change made public, with no
credentials: the same data event as the reads of the exports bucket (`GetObject`, account id anonymous), on the
bucket that is meant to be read by everyone.

## 3. What is deliberately not logged, and what is logged only with data events on

| Step | Status | Consequence |
|---|---|---|
| `ListObjects` and `GetObject` on the bucket | **Logged only if S3 data events are enabled for the bucket** (`managementEvent: false`, `eventCategory: Data`). By default CloudTrail logs bucket-level calls and not requests to objects (S1). The story assumes data events are on for `partner-exports` | With data events off, rows 5 to 9 do not exist. The change (rows 1 and 3) and both findings (rows 2 and 4) remain, and the honest answer to "what was read" is "unknown" |
| Who the readers are | Never logged: a request with no credentials has no identity (S2) | Address, client string, object and size are all there is |
| The engineer's reason | Not a log | The missing change ticket is the evidence: the look-alike has one, this bucket has none |

## 4. The benign look-alike (team)

The public website's asset bucket, public by design: change CHG0064120 (r7sa00), then `DeleteBucketPublicAccessBlock`
(r7sa01) and `PutBucketPolicy` for principal `*` (r7sa02) on `web-assets` by the Terraform pipeline role from inside the
VPC. Same two operations, same request shape (asserted), also `Principal: *`. What separates them: the bucket named in
a change, the pipeline role against a person's console session, `s3:GetObject` only against list and read, and the
kind of bucket (site assets against partner exports).

## 5. The pivots

| Pivot | Rows |
|---|---|
| Bucket name `partner-exports` | r7sa03, r7sa04, r7sa05, r7sa06, r7sa07 to r7sa11 |
| The engineer's session key `ASIAD3KX7WM9QEXAMPLE` | r7sa03, r7sa04, r7sa05, r7sa06 |
| First reader address | r7sa07 to r7sa10 |
| Object `2026/11/partner-a/customers_full.csv`, read from two addresses | r7sa08, r7sa11 |
| Look-alike: pipeline session key and `web-assets` | r7sa01, r7sa02 |

## 6. Roles in the team

- **Tier-1:** the High finding on the bucket. The trap is the website bucket, public and approved, earlier in the feed.
- **Tier-2:** who opened it and when (the session, the office, no change), and that reads followed from two addresses.
- **Tier-3:** scope: every data-event row on the bucket after the policy, the objects and their sizes, and the statement that reads are complete only if data events cover the whole window.
- **SOC Manager:** approve putting Block Public Access back and deleting the policy now. Hard call: the partner's pickup breaks, and the exposure is a notifiable data incident whichever way it is closed.

## 7. The solo twin

`cloud-aws-s3-public-exposure-acl` (core): the other path of the same class, an ACL instead of a policy, and a stolen
key instead of a person. An upload job's key (`svc-media-upload`) is used from outside: it lists buckets, removes Block
Public Access from `media-originals`, sets the canned ACL `public-read`, and the bucket is then listed and three
objects read with no credentials. Look-alike: the same job re-applying the canned ACL `private` from its own server.
It shares no person, address or resource with the team variant. Rows (11): CloudTrail 9, GuardDuty 2.

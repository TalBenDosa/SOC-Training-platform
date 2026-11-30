# CloudTrail evasion: story brief

Family `cloud-aws-trail-tamper`. Code: `src/app/(app)/dashboard/cloud-stories/round7-aws.ts`. Sources S1 ... are in `evidence.json`.

## 0. Plan for this use case

- **Coverage in the team pool before this change:** missing. `StopLogging` exists only in a solo story (the legacy-key organization escape).
- **Premise that differs:** the trail is not only stopped. It is first narrowed so that it still looks alive, and the team has to notice what stopped arriving. The point of the story: the tampering call is the last thing the trail records, and after it only GuardDuty speaks.
- **Family id, complexity, companies:** `cloud-aws-trail-tamper`; team variant **core**; rocketstack, globallogis, quantumbank.
- **Data sources:** CloudTrail, GuardDuty, ServiceNow. Emitters, native modules and cards exist.
- **How the team reaches it:** demo AWS companies on medium. A named organisation only when its Environment includes AWS, on medium.

| Variant | Story id | Mode | Complexity |
|---|---|---|---|
| Team Training | `cloud-aws-trail-tamper-selectors-stop` | team | core |
| Single player twin | `cloud-aws-trail-tamper-delete` | solo | core |

## 1. Premise (team)

The log shipper's user, `svc-log-shipper`, reads the trail and may configure it. Its access key is used one evening
from an outside address. It reads the trail's event selectors, then replaces them: management events write-only, no
data resources. From that moment read-only calls and S3 object reads are no longer recorded, while the trail still
delivers. Later the same key stops the trail. GuardDuty, which has its own stream, raises a finding for the stopped
trail, and then two S3 findings for the same key on a bucket whose data events had been on until the change.

## 2. Kill chain (team)

| # | Row | What the attacker does | ATT&CK | Data source | Operation | Actor | Source | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|---|
| 1 | r7ta03 | Checks the key | T1078.004 (Initial Access) | CloudTrail, STS | `GetCallerIdentity` | IAMUser `svc-log-shipper`, `AKIAC7RN5XQ2LEXAMPLE` | 192.0.2.123 | The log shipper's key at a public address |
| 2 | r7ta04 | Lists the trails | T1580 (Discovery) | CloudTrail, `cloudtrail.amazonaws.com` | `DescribeTrails` | same | same | Interest in the logging itself |
| 3 | r7ta05 | Reads the selectors | T1580 | CloudTrail | `GetEventSelectors` (`trailName`) | same | same | The last read-only call the trail will ever show for this key |
| 4 | r7ta06 | Narrows the trail | T1685.002 Disable or Modify Cloud Log (Defense Impairment) | CloudTrail | `PutEventSelectors` | same | same | `readWriteType` `WriteOnly`, `dataResources` empty: reads and S3 object access stop being recorded |
| 5 | r7ta07 | Stops the trail | T1685.002 | CloudTrail | `StopLogging` (`name`) | same | same | **The last record the trail delivers** |
| 6 | r7ta08 | (detection) | T1685.002 | GuardDuty | `Stealth:IAMUser/CloudTrailLoggingDisabled`, Low | key of `svc-log-shipper` | same | The trail is off; same key, address and API as row 5 |
| 7 | r7ta09 | (seen by GuardDuty only) | T1619 (Discovery) | GuardDuty | `Discovery:S3/AnomalousBehavior`, Low, api `ListObjects`, bucket `finance-reports` | same key | same | The key is working in S3. There is no CloudTrail row for it |
| 8 | r7ta10 | (seen by GuardDuty only) | T1530 (Collection) | GuardDuty | `Exfiltration:S3/AnomalousBehavior`, High, api `GetObject` | same key | same | Objects are being read from a bucket that had data events until row 4 |

Rows per data source (team, 12): CloudTrail 8 (5 attack, 3 look-alike), GuardDuty 3, ServiceNow 1.

## 3. What is deliberately not logged

| Step | Why there is no row | How the story stays investigable |
|---|---|---|
| Read-only management calls after row 4 | A read call does not match a write-only selector (S3) | The absence is the evidence: reads by this key stop appearing although the key is still active |
| S3 object reads after row 4 | Data events are logged only for the resources a selector names, and none is named (S3) | GuardDuty's S3 findings (rows 7 and 8); S3 Protection does not depend on the trail (S9) |
| Everything after row 5, in the trail | `StopLogging` suspends recording and delivery (S2) | The tampering call is the trail's last record. GuardDuty consumes management events through an independent stream (S6) and keeps reporting |
| The individual calls behind rows 7 and 8 | GuardDuty reports findings, not events | API name, bucket, key and address are in the finding. CloudTrail Event history in the account still holds management events for 90 days (S1), but it is not delivered to the SIEM and holds no data events |

## 4. The benign look-alike (team)

An approved cost change (CHG0064133, r7ta00): a security engineer reads the selectors (r7ta01) and replaces them
(r7ta02) from the office console. Same two operations on the same trail, same record shape. What separates them is in
the values: `readWriteType` `All` with two sensitive buckets still named, against `WriteOnly` with none; a person's
Identity Center session from the office against a service key from outside; a change ticket against nothing.

The key at its ordinary work (r7ta02b): the log shipper runs on the SIEM collector behind the office egress and calls
`GetCallerIdentity` with this same key when its service starts. Same key, same call and same IAM user record as the
first attack row (r7ta03); what separates them is the address (the office egress against an outside address) and the
client build. Without it, an IAM user record in a feed whose other CloudTrail rows are all role sessions would mark the
attack by its shape alone.

## 5. The pivots

| Pivot | Rows |
|---|---|
| Access key `AKIAC7RN5XQ2LEXAMPLE` | r7ta02b (its ordinary use from the office egress), r7ta03 to r7ta07 (CloudTrail), r7ta08 to r7ta10 (GuardDuty) |
| Attacker address | r7ta03 to r7ta10 |
| Trail name `org-audit-trail` | r7ta01, r7ta02, r7ta05, r7ta06, r7ta07 |
| Bucket `finance-reports`: kept in the data events by the approved change, named by the findings after the trail stopped | r7ta02, r7ta09, r7ta10 |

## 6. Roles in the team

- **Tier-1:** the Low finding "CloudTrail logging was disabled". It is Low by the product's default, which is the trap, next to an approved selector change on the same trail.
- **Tier-2:** the order: selectors read, selectors replaced, trail stopped, by a service key from outside; and that no CloudTrail row exists for what the two S3 findings describe.
- **Tier-3:** scope without logs: what the key could reach, what GuardDuty names, what Event history in the account can still give, and the statement that the window between row 4 and now is partly blind.
- **SOC Manager:** approve deactivating the log shipper's key, restoring the selectors and starting the trail. Hard call: the key is how logs reach the SIEM, so cutting it stops log shipping for every account it serves until a new key is issued.

## 7. The solo twin

`cloud-aws-trail-tamper-delete` (core): another path of the same class. An operations engineer's Identity Center
session is used from an outside address with the CLI: it lists buckets, reads the trail's settings (`DescribeTrails`,
`GetTrailStatus`, `GetEventSelectors`) and deletes the account's own trail (`DeleteTrail`). GuardDuty raises the
Stealth finding, and later an S3 exfiltration finding for the same session. Look-alike: an approved deletion of a
duplicate trail from the office (CHG0064098). Rows (10): CloudTrail 7, GuardDuty 2, ServiceNow 1.

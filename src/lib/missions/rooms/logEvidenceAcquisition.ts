/**
 * log-evidence-acquisition (IR track): the room's practical missions.
 *
 *  - iracq-mx1 (SIGNATURE) "Check the Trail Copies Against the Digest": the learner compares the
 *    hashes Torben computed on his copies with the signed CloudTrail digest, finds the copy that does
 *    not match, decides the fix and writes the manifest row for EV-04.
 *  - iracq-mx2 "Which Ticket Covers This Retention Change?": before the verdict on the evidence
 *    bucket the learner matches the CloudTrail record to the change tickets (one near miss).
 */
import type { MissionTask } from "../types";

const MENTOR = "Iolanthe Valdane";
const PFX = "AWSLogs/482915307716/CloudTrail/eu-west-2/2026/11/10/482915307716_CloudTrail_eu-west-2_";
const F1 = "20261110T0215Z_Q2v8LmNcE1aRk7Tz.json.gz";
const F2 = "20261110T0220Z_XUJ6wUozTUXEYb00.json.gz";
const F3 = "20261110T0225Z_h9JpW3sYd0BfGx4K.json.gz";

export const IRACQ_MX1: MissionTask = {
  type: "mission",
  id: "iracq-mx1",
  heading: "Check the Trail Copies Against the Digest",
  mentor: MENTOR,
  story: "12 November, 11:10 UTC. Torben has copied three trail files from 10 November into the delivery folder and hashed them on his evidence workstation. Before the manifest row for EV-04 goes to counsel, Iolanthe wants every copy checked against the digest that CloudTrail signed at delivery. \"If one does not match, I want to know which, why, and what you did about it, in the row itself.\"",
  objective: "Compare your copies with the signed digest, find the copy that does not match, choose the fix and write EV-04's manifest row.",
  artifacts: [
    {
      id: "digest",
      title: "CloudTrail digest file covering 10 November 02:00 to 03:00 UTC (extract)",
      format: "mono",
      body: JSON.stringify({
        digestStartTime: "2026-11-10T02:00:00Z", digestEndTime: "2026-11-10T03:00:00Z",
        digestS3Bucket: "oakhaven-cloudtrail-logs", digestSignatureAlgorithm: "SHA256withRSA",
        logFiles: [
          { s3Bucket: "oakhaven-cloudtrail-logs", s3Object: PFX + F1, hashValue: "8576faac47a24b6c0a561c2e695de95469d944d04febd0e0a2d0122bbd3b74e2", hashAlgorithm: "SHA-256", newestEventTime: "2026-11-10T02:13:52Z", oldestEventTime: "2026-11-10T02:04:11Z" },
          { s3Bucket: "oakhaven-cloudtrail-logs", s3Object: PFX + F2, hashValue: "419f22cb13331067c27594b3b9dc9191e36fa99415f43af11bb81789b17730cd", hashAlgorithm: "SHA-256", newestEventTime: "2026-11-10T02:18:40Z", oldestEventTime: "2026-11-10T02:09:03Z" },
          { s3Bucket: "oakhaven-cloudtrail-logs", s3Object: PFX + F3, hashValue: "f25967fbc2a693b66a453259479a17034cfe5e685b3b029915988359b80bd39b", hashAlgorithm: "SHA-256", newestEventTime: "2026-11-10T02:23:15Z", oldestEventTime: "2026-11-10T02:16:47Z" },
        ],
      }, null, 2),
    },
    {
      id: "ws",
      title: "Torben's evidence workstation, delivery-01/EV-04/",
      format: "mono",
      body: [
        "$ sha256sum *.json.gz",
        `abfc8d89730ffb8a1d02ba3a651ad7ac12f7414431e59990e635de31cc1b1ea9  482915307716_CloudTrail_eu-west-2_${F1}`,
        `6467b16daa89d60b561b357619d12998ed700d7b6643c5b1fd904fc63595a7d9  482915307716_CloudTrail_eu-west-2_${F2}`,
        `bf1aa13243690457a715a93f1a6a055e72054b790b44c0d121aeb0693ecd8079  482915307716_CloudTrail_eu-west-2_${F3}`,
        "",
        "$ for f in *.json.gz; do printf '%s  ' \"$(zcat \"$f\" | sha256sum | cut -d' ' -f1)\"; echo \"$f\"; done",
        `8576faac47a24b6c0a561c2e695de95469d944d04febd0e0a2d0122bbd3b74e2  482915307716_CloudTrail_eu-west-2_${F1}`,
        `7a0733f4215c6ef92fe3d4ff7683140c036ae4e966766004f529a95733149783  482915307716_CloudTrail_eu-west-2_${F2}`,
        `f25967fbc2a693b66a453259479a17034cfe5e685b3b029915988359b80bd39b  482915307716_CloudTrail_eu-west-2_${F3}`,
        "",
        "$ cat ../EV-04_validate-logs.txt   (run in place on S3 at 10:31 UTC, before copying)",
        "Results requested for 2026-11-08T00:00:00Z to 2026-11-12T00:20:00Z",
        "Results found for 2026-11-08T00:00:00Z to 2026-11-12T00:20:00Z:",
        "96/96 digest files valid",
        "1152/1152 log files valid",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "check", xp: 35,
      prompt: "1. Decide which of Torben's two hash lists should be compared with the digest's hashValue.\n2. Compare each file's value with the digest, file by file.\n3. Decide what the mismatch means, given that validate-logs found every file valid in place, and what Torben does next.",
      artifactIds: ["digest", "ws"],
      fields: [
        {
          id: "list", label: "Which list do you compare with the digest?", format: "choice",
          options: ["The hashes of the decompressed content (zcat | sha256sum)", "The hashes of the .json.gz files (sha256sum *.json.gz)"],
          accept: ["The hashes of the decompressed content (zcat | sha256sum)"],
          coach: "Read the third reading on what the digest's hashValue covers.",
          traps: [{ value: "The hashes of the .json.gz files (sha256sum *.json.gz)", say: "The digest hashes the uncompressed log content. A .gz hash never matches it, even for a perfect copy." }],
        },
        {
          id: "file", label: "The copy that does not match (its delivery time stamp, for example 20261110T0000Z)", format: "text",
          accept: ["20261110T0220Z", "re:20261110T0220Z", "re:XUJ6wUozTUXEYb00"],
          coach: "Compare the decompressed hash of each file with the digest's hashValue for the same s3Object.",
        },
        {
          id: "means", label: "What does the mismatch mean, and what does Torben do?", format: "choice",
          options: [
            "His copy differs from the delivered file: copy it again from S3, re-hash, and note the failed copy in the manifest",
            "The trail file was tampered with in S3: stop and report the trail as compromised",
            "Nothing: validate-logs passed, so the copy can go to counsel as it is",
          ],
          accept: ["His copy differs from the delivered file: copy it again from S3, re-hash, and note the failed copy in the manifest"],
          coach: "validate-logs checked the files where CloudTrail delivered them. Which object does a mismatch on the workstation point at?",
          traps: [
            { value: "The trail file was tampered with in S3: stop and report the trail as compromised", say: "validate-logs, run in place, found all 1152 log files valid. The file in S3 matches its signed digest; the difference is in the copy." },
            { value: "Nothing: validate-logs passed, so the copy can go to counsel as it is", say: "validate-logs vouches for the file in S3, not for the copy you deliver. A copy that does not match is not the original." },
          ],
        },
      ],
      hint: "First decide what the digest's hash is a hash of. Then compare like with like, one file at a time.",
      where: "Digest: logFiles[].s3Object and hashValue. Workstation: the second list, file by file. The validate-logs output: where it was run.",
      worked: "The digest's hashValue is the SHA-256 of the uncompressed content, so the zcat list is the one to compare. 0215Z and 0225Z match. 20261110T0220Z_XUJ6wUozTUXEYb00 gives 7a0733f4... against 419f22cb... in the digest. validate-logs ran in place and found all files valid, so the file in S3 is intact and Torben's copy is not: he copies it again (the collection role's GetObject records the new read), re-hashes it and records the failed first copy in the manifest.",
      debrief: "A signed digest lets you prove a copy is the original without trusting the person who made it. Comparing the wrong hash (of the .gz) would have flagged every file; comparing none would have sent a bad copy to counsel.",
    },
    {
      kind: "report", id: "row", xp: 25,
      prompt: "Write EV-04's manifest row notes for counsel's examiner: what was checked, what failed, what was done.",
      slots: [
        {
          id: "integrity", label: "Integrity check", maxWords: 60, placeholder: "Which check, against what, result",
          checks: [
            { label: "Names the digest or validate-logs", anyOf: ["digest", "validate-logs"] },
            { label: "Says the comparison is on decompressed content", anyOf: ["decompress", "uncompress", "zcat", "uncompressed"] },
          ],
        },
        {
          id: "gap", label: "Known issue and resolution", maxWords: 60, placeholder: "Which file, what happened, what was done",
          checks: [
            { label: "Names the file", anyOf: ["0220Z", "XUJ6wUozTUXEYb00"] },
            { label: "Says it was copied again", anyOf: ["re-copied", "recopied", "copied again", "copy again", "re-collected", "new copy"] },
            { label: "Says the new copy was hashed", anyOf: ["re-hash", "rehash", "hashed again", "hash", "sha-256", "sha256"] },
          ],
          forbidden: [{ pattern: "re:tamper(ed|ing)? (in|on|with) (the )?(s3|trail|bucket)", say: "validate-logs found the delivered file valid; nothing points to tampering in S3." }],
        },
      ],
      solution: {
        slots: {
          integrity: "validate-logs run in place at 10:31 UTC found all digest and log files valid. Each copy's decompressed content (zcat | sha256sum) was compared with the digest hashValue.",
          gap: "The first copy of 20261110T0220Z_XUJ6wUozTUXEYb00 did not match the digest. It was copied again from S3, re-hashed and matched; the failed copy is kept aside and listed.",
        },
      },
      hint: "An examiner must be able to repeat each check from your words alone.",
      where: "Your answers in the previous step and the validate-logs output.",
      worked: "Integrity: validate-logs in place (10:31 UTC) all valid; each copy's decompressed SHA-256 compared with the digest hashValue.\nIssue: first copy of 20261110T0220Z_XUJ6wUozTUXEYb00 did not match; re-copied from S3, re-hashed, matched; failed copy retained and listed.",
      debrief: "A manifest that records its own failed copy is stronger, not weaker: it shows the check worked. Counsel's examiner can repeat both comparisons from the row.",
    },
  ],
};

export const IRACQ_MX2: MissionTask = {
  type: "mission",
  id: "iracq-mx2",
  heading: "Which Ticket Covers This Retention Change?",
  mentor: MENTOR,
  story: "13 November, 09:05 UTC. Oakhaven's Sentinel rule \"Retention change on IR evidence objects\" fires on a PutObjectLockRetention record in the evidence bucket. Torben remembers that counsel asked for longer retention. Iolanthe: \"Remembering is not evidence. Find the ticket whose prefix, date and mode match this object, or tell me none does.\"",
  objective: "Match the CloudTrail record to the change tickets and name the one that covers it.",
  artifacts: [
    {
      id: "ct",
      title: "CloudTrail data event (extract)",
      format: "mono",
      body: JSON.stringify({
        eventTime: "2026-11-13T09:04:31Z", eventName: "PutObjectLockRetention",
        userIdentity: { type: "AssumedRole", arn: "arn:aws:sts::482915307716:assumed-role/oak-ir-evidence-owner/iolanthe.valdane" },
        requestParameters: { bucketName: "oakhaven-ir-evidence", key: "INC0071564/delivery-01/EV-03_SecurityEvent_OAK-FS02.csv", retention: { Mode: "COMPLIANCE", RetainUntilDate: "2029-11-30T00:00:00Z" } },
        additionalEventData: { objectRetentionInfo: "{\"retentionMode\":\"COMPLIANCE\",\"retainUntilDate\":\"2029-11-30T00:00:00Z\"}" },
        readOnly: false, eventCategory: "Data",
      }, null, 2),
    },
    {
      id: "tix",
      title: "Change tickets on the evidence bucket (extract)",
      format: "text",
      body: "CHG0040871. Approved 12 November. Implementer: evidence owner (role oak-ir-evidence-owner). Scope: objects under INC0071564/delivery-01/. Change: extend Object Lock retention, COMPLIANCE mode, to 2029-11-30, at counsel's written request.\n\nCHG0040879. Awaiting approval. Implementer: evidence owner. Scope: objects under INC0071564/delivery-02/. Change: extend Object Lock retention, COMPLIANCE mode, to 2029-11-30.\n\nCHG0040855. Approved 9 November. Implementer: platform team. Scope: bucket oakhaven-cloudtrail-logs. Change: lifecycle rule moving trail files older than 365 days to archive storage.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the record: who, which object key, which mode and date.\n2. Check each ticket's scope (prefix), state, implementer and change.\n3. Name the ticket that covers this record, or type none.",
      artifactIds: ["ct", "tix"],
      fields: [
        {
          id: "chg", label: "The ticket that covers this retention change (number, or none)", format: "text",
          accept: ["CHG0040871"],
          coach: "The object key's prefix, the mode, the retain-until date and the approval state must all fit.",
          traps: [
            { value: "CHG0040879", say: "Same change, but for delivery-02 and not yet approved. The object key is under delivery-01." },
            { value: "CHG0040855", say: "That ticket is a lifecycle rule on the trail bucket, not retention on evidence objects." },
          ],
        },
        {
          id: "mode", label: "Does the retention set match the ticket's mode and date?", format: "choice",
          options: ["Yes: COMPLIANCE until 2029-11-30", "No: the mode is weaker than approved", "No: the date is earlier than approved"],
          accept: ["Yes: COMPLIANCE until 2029-11-30"],
          coach: "Read additionalEventData.objectRetentionInfo, the resulting mode and date.",
        },
      ],
      hint: "Prefix first: a ticket for another delivery folder covers none of these objects.",
      where: "Record: requestParameters.key, retention, objectRetentionInfo, userIdentity.arn. Tickets: scope, state, change.",
      worked: "The key is under INC0071564/delivery-01/, the role is oak-ir-evidence-owner, and objectRetentionInfo shows COMPLIANCE until 2029-11-30. CHG0040871 is approved for that prefix, mode and date. CHG0040879 is delivery-02 and unapproved; CHG0040855 is another bucket.",
      debrief: "The ticket covers the record only when the prefix, the mode, the date and the approval all line up. Here they do, so the verdict that follows rests on a record you checked, not on a memory of counsel's request.",
    },
  ],
};

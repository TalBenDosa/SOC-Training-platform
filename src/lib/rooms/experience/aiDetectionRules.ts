import type { RoomExperience } from "./types";

// "Operation Standing Order" for the "ai-detection-rules" room.
// Script: docs/campaign/122-ai-detection-rules.md.
// Station task ids must match the room's task order exactly (see getRoomExperience). Room order kept.
//
// The room's own world: Pellham University and Ngozi Adeyemi, its detection engineer, as in the readings
// and graded tasks (Tomasz Wieczorek appears in the readings and is not used as a lab character).
// Signature: a detection rule is a standing order the SIEM follows on a schedule. The labs write it
// (Sigma and KQL), set its threshold and window from a baseline, tune it against real cases, repair one
// that floods the queue, and find out why one never fires.
// Game mix: hunt + portal + tune, plus reader x2, sort, worksheet and trace (field and guided work).
// Lab data differs from the graded tasks:
// - The Sigma reader and the sort use an IAM rule (CreateAccessKey or CreateLoginProfile for svc-bedrock-*
//   users, rotation role excluded, level medium). The graded rule is the Bedrock invocation logging rule
//   (qf1, q1, la1); its event names are never shown. No sort item is a record whose event name falls
//   outside the list (q1) or a filtered role making an unfiltered call (la1), and no lab names the fields
//   of an alert title (la1, f1): the sort shows a weak and a strong title on another rule as data.
// - The worksheet baselines four other identities (pel-course-tutor, pel-grants-assistant,
//   pel-timetable-bot, pel-alumni-chat) and asks for placement, a double count and headroom, never what a
//   lowered threshold would do (q2). The tune counts AccessDenied errors and distinct models, not
//   invocations per hour (qf2). No lab writes a KQL count per identity per hour: the fieldNotes describe
//   the aggregation in words.
// - The portal works a false positive from a rule on source addresses (CloudFormation service calls),
//   in Sentinel, not a proxy upload with a service request (ac1). The queue before it closes three IAM
//   credential alerts; its benign one is decided by a change record for that admin, service user and
//   dates, never a proxy upload, a licensed service or a data protection approval.
// - The correlation reader shows value_count on models per key and temporal_ordered on a console sign-in
//   followed by a guardrail deletion grouped by sourceIPAddress; the graded sequence (qf3) is never shown.
// - The hunt reviews a draft IAM rule (DeleteRolePolicy on iam.amazonaws.com) with the display name "IAM",
//   a lower-case name and a raw field name as the mistakes; it never filters Bedrock. The trace debugs a
//   Lambda Invoke rule (data events, then a late record) and states no conclusion in its primer. The
//   graded InvokeAgent, InvokeModel and bedrock-runtime cases (m1, q3) are never shown.

const ACCOUNT = "444455556666";

export const AI_DETECTION_RULES: RoomExperience = {
  roomId: "ai-detection-rules",
  codename: "Operation Standing Order",
  theme: "standingorder",
  handler: { name: "Ngozi Adeyemi", role: "Detection Engineer, Pellham University" },
  briefing: [
    "Pellham University. The applications call Amazon Bedrock all day, and the security team has no rule that watches them.",
    "A detection rule is a standing order. The SIEM carries it out on a schedule, day and night, exactly as written.",
    "Write it loose and it floods the queue. Write it wrong and it stays silent, and silence looks like safety.",
    "Ngozi Adeyemi wants rules that catch the real cases and leave the analysts alone the rest of the time.",
  ],
  mission: "Read and write a Sigma rule, set a threshold from a baseline, tune a rule against real cases, repair a rule that floods the queue, build a sequence, and find out why a rule never fires.",
  estimate: "~60 min",
  look: { primary: "#c7d2fe", secondary: "#86efac", warn: "#fb923c" },
  scene: "facilitystandingorder",
  layout: "facility",
  stations: [
    {
      id: "single",
      label: "One Record, One Rule",
      topic: "The single-event match · Sigma maps, lists and conditions · narrow exclusions · the level",
      tagline: "Write the first order",
      building: "office",
      taskIds: ["airule-r1", "airule-q1", "airule-qf1"],
    },
    {
      id: "firstalert",
      label: "The First Alert",
      topic: "Reading the record that matched · who, with which key, from where · the first check",
      tagline: "The order was carried out",
      building: "emergency",
      taskIds: ["airule-la1"],
    },
    {
      id: "counting",
      label: "Counting",
      topic: "Threshold rules · baselines and percentiles · the streaming double count · the KQL summarize",
      tagline: "How many is too many?",
      building: "lab",
      taskIds: ["airule-r2", "airule-qf2", "airule-q2"],
    },
    {
      id: "fired",
      label: "Fired Is Not Hostile",
      topic: "True positive, benign true positive and false positive · fix the rule or exclude the case",
      tagline: "The rule worked. Now what?",
      building: "ticket",
      taskIds: ["airule-ac1"],
    },
    {
      id: "silent",
      label: "The Silent Rule",
      topic: "Sequence rules · Sigma correlation · testing · the silent-rule checklist · alert text",
      tagline: "Silence is not safety",
      building: "control",
      taskIds: ["airule-r3", "airule-qf3", "airule-m1", "airule-o1", "airule-q3", "airule-f1"],
      boss: true,
    },
  ],
  personas: {
    "airule-q1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Before it goes live, tell me what this selection will and won't match." },
    "airule-qf1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "The frame is typed. Fill the gaps the way we agreed." },
    "airule-la1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Our first alert. Read it as the person who wrote the rule." },
    "airule-qf2": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Now the counting rule, in the SIEM's own language." },
    "airule-q2": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "A colleague wants a different number. Check it against the baseline." },
    "airule-ac1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "The second counting rule fired this morning. Your call." },
    "airule-qf3": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Two rules, one story. Tie them together." },
    "airule-m1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Five quiet rules. Put a cause to each." },
    "airule-o1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Walk me through how a rule gets from a blank page to live." },
    "airule-q3": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "Three weeks without a single result. Where do you start?" },
    "airule-f1": { name: "Ngozi Adeyemi", role: "Detection Engineer", line: "The cloud team is waiting for one value." },
  },
  briefings: {
    // ── Reading 1: the single-event match in Sigma ──
    "airule-r1": [
      {
        kind: "reader",
        title: "Read a Sigma Rule Before It Runs",
        teaches: "Reading a Sigma detection block by block: the selection, its fields and lists, the exclusion block, the condition that joins them and the level. It practises the first reading on another Pellham rule. On the job you read every rule this way before you trust its alerts.",
        hints: [
          "Each named block under detection is a set of field and value pairs. The condition line is the only place that says how the blocks combine.",
          "A value written as a list of lines that start with a dash is a list. The exclusion block trusts one role; the role name sits in the ARN after assumed-role.",
        ],
        primer: {
          title: "How a Sigma detection reads",
          fold: true,
          points: [
            "Fields inside one block are joined with **AND**: every field must match.",
            "A field given a list of values matches if **any one** of them matches (OR).",
            "A modifier after a bar changes the comparison: `|startswith`, `|endswith`, `|contains`. Comparisons ignore upper and lower case.",
            "`condition` combines the blocks by name. A second block can describe accepted activity, and `not` removes it from the results.",
            "`level` runs informational, low, medium, high, critical.",
          ],
          example: {
            label: "Worked example (a Linux rule, not in the lab)",
            lines: [
              "`selection:` `Image|endswith: /curl` and `CommandLine|contains:` a list of `--upload-file` and `-T `",
              "Fires for curl with either upload option. curl without one of them does not match the block.",
            ],
          },
        },
        prompt: "Ngozi's second rule is ready for review: it watches new credentials for the service users that call Bedrock. Read it line by line, then answer from the rule itself.",
        source: "pel_iam_service_user_credential.yml · Pellham detection repository",
        lines: [
          "title: Pellham IAM Credential Created For Bedrock Service User",
          "id: 7c1e4b52-0a9d-4f3e-b6c8-2d5f9e1a3b70",
          "status: experimental",
          "logsource:",
          "    product: aws",
          "    service: cloudtrail",
          "detection:",
          "    selection:",
          "        eventSource: iam.amazonaws.com",
          "        eventName:",
          "            - CreateAccessKey",
          "            - CreateLoginProfile",
          "        requestParameters.userName|startswith: svc-bedrock-",
          "    filter_rotation:",
          `        userIdentity.arn|startswith: 'arn:aws:sts::${ACCOUNT}:assumed-role/pel-key-rotation/'`,
          "        eventName: CreateAccessKey",
          "    condition: selection and not filter_rotation",
          "level: medium",
        ],
        notes: {
          0: "title: what a reader of the alert sees first. It decides nothing about matching.",
          1: "id: a unique identifier, so the rule can be referred to after it is renamed.",
          2: "status: experimental means the rule is new and still being watched for noise.",
          3: "logsource: which logs the rule is written for. A converter uses it to pick the right table.",
          6: "detection: the start of the matching logic.",
          8: "eventSource: one value. Every record must come from IAM to match.",
          12: "A field with the startswith modifier: the user name must begin with svc-bedrock-.",
          13: "The name of the second block. The name alone does nothing until the condition uses it.",
        },
        objectives: [
          { id: "o1", type: "line", answer: [16], task: "Tap the line that decides how the two blocks combine into an alert.", hint: "Blocks only describe; one line combines them.", why: "condition names both blocks: a record must match selection and must not match filter_rotation." },
          { id: "o2", type: "line", answer: [9, 10, 11], task: "Tap a line that lets a record match with either of two values in one field.", hint: "Look for a field followed by lines that start with a dash.", why: "eventName is given a list. Either CreateAccessKey or CreateLoginProfile satisfies that one field." },
          { id: "o3", type: "value", answer: ["pel-key-rotation"], task: "Type the name of the role the exclusion block trusts.", hint: "Read the ARN in the exclusion block, after assumed-role.", why: "pel-key-rotation is the role of the job that rotates the service users' keys on a schedule." },
          { id: "o4", type: "value", answer: ["medium"], task: "Type the level the alert will carry.", hint: "The last line of the file.", why: "medium. Ngozi set it below high because a new key for a service user has a common, planned cause." },
        ],
        lesson: "Read a Sigma rule from the blocks to the condition: each block is an AND of its fields, each list is an OR of its values, and only the condition says which blocks raise the alert.",
        fieldNote: "Pellham keeps rules as YAML files in a repository. A converter such as pySigma turns each one into the SIEM's own query, so a reviewer reads the YAML, not the generated query.",
      },
      {
        kind: "sort",
        title: "Would the Rule Fire?",
        teaches: "Running a Sigma rule in your head against real records: does each field match, does the exclusion remove it, and does case matter. It practises the matching rules of the first reading on the IAM rule from the previous lab. On the job this is how you predict noise before a rule goes live.",
        hints: [
          "Check the selection first, field by field. Only a record that passes every field of it can raise an alert.",
          "Then check the exclusion: it removes only a record that matches all of its own fields. Remember that letter case never decides a Sigma match.",
        ],
        primer: {
          title: "Match first, then exclude",
          fold: true,
          points: [
            "A record raises an alert when it matches the selection and does not match the exclusion block.",
            "One field of the selection that does not match is enough to leave the record out.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: `eventName: DeleteBucket` and `requestParameters.bucketName|startswith: pel-exam-`, excluding role `pel-cleanup`.",
              "DeleteBucket of pel-exam-2019 by pel-admin: alert. DeleteBucket of pel-web-assets by pel-admin: no alert, the bucket name fails.",
              "Weak title: `S3 alert`. Strong title: `Exam bucket pel-exam-2019 deleted`, the action and the bucket it hit.",
            ],
          },
        },
        prompt: "Here are Wednesday's IAM records from Pellham's trail. Put each one where the rule from the last lab would put it. Every record comes from iam.amazonaws.com.",
        buckets: [
          { id: "alert", label: "Alert raised" },
          { id: "quiet", label: "No alert" },
        ],
        items: [
          { id: "s1", text: "CreateAccessKey for svc-bedrock-tutor by assumed-role/pel-cloud-admin/r.brennagh", bucket: "alert", why: "Every selection field matches, and the caller is not the rotation role, so the exclusion does not apply." },
          { id: "s2", text: "CreateAccessKey for svc-bedrock-tutor by assumed-role/pel-key-rotation/rotation-8812", bucket: "quiet", why: "The selection matches, and so does every field of filter_rotation: the rotation role making the call it was excluded for." },
          { id: "s3", text: "CreateAccessKey for svc-library-sync by assumed-role/pel-cloud-admin/r.brennagh", bucket: "quiet", why: "The user name does not start with svc-bedrock-. One field fails, so the whole selection fails." },
          { id: "s4", text: "CreateLoginProfile for svc-bedrock-grants by IAM user pel-breakglass", bucket: "alert", why: "CreateLoginProfile is in the list and the user name fits. A console password for a service user is exactly what the rule is for." },
          { id: "s5", text: "CreateAccessKey for SVC-Bedrock-Grants (capitals as typed in the request) by assumed-role/pel-cloud-admin/r.brennagh", bucket: "alert", why: "Sigma compares without regard to case, so SVC-Bedrock- still starts with svc-bedrock-." },
          { id: "s7", text: "CreateAccessKey for svc-bedrock-tutor by assumed-role/pel-key-rotation-test/rotation-0042", bucket: "alert", why: "The ARN begins with assumed-role/pel-key-rotation-test/, not assumed-role/pel-key-rotation/. The trailing slash in the filter keeps look-alike role names out of the exclusion." },
        ],
        fieldNote: "Before a rule is enabled, Pellham replays two weeks of real records through the converted query and reads every match. The ones that should not be there become the first tuning list.",
      },
    ],

    // ── Reading 2: thresholds and baselines ──
    "airule-r2": [
      {
        kind: "worksheet",
        title: "From Baseline to Threshold",
        teaches: "Turning a baseline into a threshold: placing the number above every normal busy hour, seeing what a missing event-type filter does to a count, and measuring how much a small identity could grow unseen. It practises the second reading on four other Pellham identities. On the job this is the arithmetic behind every counting rule.",
        hints: [
          "For placement, look at the Highest hour column, not the percentile: the threshold must clear the busiest normal hour of every identity.",
          "A streamed call leaves two records. For headroom, divide the threshold by the identity's own highest hour and keep the whole number.",
        ],
        primer: {
          title: "A baseline, a threshold, a weakness",
          fold: true,
          points: [
            "A **baseline** measures normal with the same grouping and window as the rule, over weeks of your own history.",
            "The **99th percentile** is the value 99 percent of hours stay at or below. The **highest hour** is the busiest one seen.",
            "One threshold for everyone protects the busy identities from noise and leaves the quiet ones room to grow unnoticed.",
            "A streaming call writes an `AwsApiCall` record and, when the stream ends, an `AwsServiceEvent` record.",
          ],
          example: {
            label: "Worked example (failed sign-ins, another table)",
            lines: [
              "Failed sign-ins per user per hour, 21 days: highest normal hour 14.",
              "A threshold of more than 20 sits above it. A user whose highest hour is 3 could fail 6 times as often and stay under it.",
            ],
          },
        },
        prompt: "Ngozi measured 21 days of hourly model invocations for four more Pellham identities, counting only AwsApiCall records. Work out the answers from the table.",
        caption: "Bedrock invocations per identity per hour · 21 days · AwsApiCall only",
        columns: ["Identity", "99th percentile per hour", "Highest hour", "Calls that stream"],
        rows: [
          ["pel-course-tutor", "520", "610", "All"],
          ["pel-grants-assistant", "140", "180", "None"],
          ["pel-timetable-bot", "60", "75", "None"],
          ["pel-alumni-chat", "25", "40", "Half"],
        ],
        questions: [
          { id: "w1", q: "Ngozi wants one threshold above every identity's highest hour, rounded up to the next whole hundred. Type that number.", hint: "Find the largest value in the Highest hour column.", answer: ["700"], why: "The busiest normal hour is 610, so the next whole hundred above it is 700. No identity reached that in 21 days." },
          { id: "w2", q: "A draft of the rule forgot to keep only AwsApiCall. How many records would it count for the tutor identity's highest hour?", hint: "Every call of that identity streams.", answer: ["1220", "1,220"], why: "610 streamed calls write 610 AwsApiCall records and 610 AwsServiceEvent records: 1220 counted, double the real figure." },
          { id: "w3", q: "With the threshold at more than 700, how many times its own highest hour could the timetable bot reach and still not alert? Type a whole number.", hint: "Divide and round down.", answer: ["9"], why: "75 times 9 is 675, under the threshold; 75 times 10 is 750, over it. The bot could run nine times its busiest hour unseen." },
        ],
        fieldNote: "Ngozi builds a baseline as two passes over 21 days of history: first an hourly total for each identity, then the 99th percentile and the maximum of those totals. A baseline is redone after any large change in how an application is used.",
      },
      {
        kind: "tune",
        title: "Tune the Probing Rule",
        teaches: "Setting the numbers of a counting rule against labelled hours until it catches every real case without flooding the queue. It practises the second reading's threshold idea on a different count: AccessDenied errors and distinct models per key per hour. On the job this is how a threshold is chosen and checked before a rule goes live.",
        hints: [
          "Deploy once and read which rows fired. Compare the probing hours with the busy normal hours one dial at a time.",
          "No single dial separates them: one normal row has many errors on one model, another tries many models with few errors. Both numbers must be high together.",
        ],
        primer: {
          title: "Two counts in one window",
          fold: true,
          points: [
            "A key that someone else is using often tries model after model, collecting `AccessDeniedException` errors on the ones Pellham never enabled.",
            "Count two things per key per hour: the errors, and the **distinct** model IDs tried. The rule fires only when both pass their numbers.",
            "Each dial trades misses for noise. Raise it until the normal hours fall silent, and stop before a real case does.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Failed sign-ins above 10 and distinct accounts above 5 per address per hour.",
              "A user mistyping a password 30 times: one account, silent. An address trying 40 accounts: fires.",
            ],
          },
        },
        prompt: "Ngozi's probing rule counts Bedrock calls that failed with AccessDeniedException, per key or role session, in one-hour windows. Ten hours from last month are labelled by the incident team. Set the two dials and deploy. You have three deploys.",
        eventColumn: "Key or session · source · hour (UTC)",
        dials: [
          { id: "errors", label: "AccessDenied errors in the hour", short: "Errors", min: 5, max: 320, step: 5, start: 5 },
          { id: "models", label: "Distinct models tried in the hour", short: "Models", min: 1, max: 25, step: 1, start: 1 },
        ],
        mode: "all",
        events: [
          { id: "e1", label: "Key ending QX2A (svc-bedrock-tutor) · 203.0.113.57 · Sun 03:00", bad: true, values: { errors: 46, models: 14 } },
          { id: "e2", label: "Session pel-research-batch/import-77 · 198.51.100.140 · Sat 22:00", bad: true, values: { errors: 28, models: 9 } },
          { id: "e3", label: "Key ending M7PB (svc-bedrock-grants) · 203.0.113.212 · Wed 01:00", bad: true, values: { errors: 133, models: 21 } },
          { id: "e4", label: "Key ending QX2A (svc-bedrock-tutor) · 198.51.100.9 · Sun 04:00", bad: true, values: { errors: 61, models: 11 } },
          { id: "b1", label: "pel-timetable-bot after its model access was removed · 10.60.12.44 · Tue 09:00", bad: false, values: { errors: 310, models: 1 } },
          { id: "b2", label: "Research group comparing models · 10.72.3.18 · Thu 14:00", bad: false, values: { errors: 9, models: 6 } },
          { id: "b3", label: "pel-course-tutor during a release · 10.60.12.40 · Mon 10:00", bad: false, values: { errors: 90, models: 2 } },
          { id: "b4", label: "A new student notebook, a.ekwueme · 10.72.9.61 · Wed 15:00", bad: false, values: { errors: 17, models: 4 } },
          { id: "b5", label: "Cloud team's model access review, r.brennagh · 10.60.1.12 · Fri 11:00", bad: false, values: { errors: 22, models: 12 } },
          { id: "b6", label: "pel-alumni-chat after a quota change · 10.60.12.47 · Mon 18:00", bad: false, values: { errors: 40, models: 3 } },
        ],
        goal: { catch: 4, maxFalse: 0 },
        deploys: 3,
        lesson: "The errors dial alone cannot beat the retry loop, and the models dial alone cannot beat the access review. Together they draw a line around what probing looks like: many errors spread over many models.",
        fieldNote: "In the SIEM both figures come from one aggregation over the failed calls: the number of rows and the number of distinct model IDs for each key in each window. Sigma writes the distinct figure as a value_count correlation.",
      },
    ],

    // ── Drill before the graded verdict: a rule that floods the queue ──
    "airule-ac1": [
      {
        kind: "queue",
        title: "Three Credential Alerts, Three Labels",
        teaches: "Closing alerts from one rule with the right label: escalate what nobody allowed, close as benign what a change record really covers, and send a misfiring rule back for repair. It practises the end of the second reading on the IAM credential rule. On the job the label decides what happens to the rule next.",
        hints: [
          "First ask whether the record is what the rule describes at all. Read the converted query in the context before you judge the activity.",
          "If the rule fired correctly, use Verify with IT. A change record counts only if it names this admin, this service user and this day.",
        ],
        primer: {
          title: "Did the rule work, and was it allowed?",
          fold: true,
          points: [
            "**True positive**: the rule caught what it describes, and nothing allows it. Escalate.",
            "**Benign true positive**: the rule caught what it describes, and a record of approval covers it. Close, and note the record.",
            "**False positive**: the rule matched something it does not describe. The rule goes back for repair.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: firewall rule added outside business hours. It fires at 22:10 for an engineer named on tonight's approved change: benign.",
              "The same change, but approved for last week: nothing covers tonight. Ask before you close.",
            ],
          },
        },
        prompt: "Ngozi's rule \"IAM credential created for Bedrock service user\" raised three alerts on Tuesday 24 November. Open each one, read it, and close or escalate it.",
        console: "SIEM · Incidents",
        actions: [
          { id: "btp", label: "Close: benign true positive", tone: "close" },
          { id: "fp", label: "Close: false positive, repair the rule", tone: "close" },
          { id: "esc", label: "Escalate", tone: "escalate" },
        ],
        alerts: [
          {
            id: "q1", time: "02:51", severity: "Medium", rule: "IAM credential created for Bedrock service user", entity: "pel-breakglass (IAM user)",
            fields: [
              { k: "eventName", v: "CreateLoginProfile" },
              { k: "requestParameters.userName", v: "svc-bedrock-tutor" },
              { k: "userIdentity.arn", v: `arn:aws:iam::${ACCOUNT}:user/pel-breakglass` },
              { k: "sourceIPAddress", v: "203.0.113.140 (not a Pellham range)" },
              { k: "userAgent", v: "aws-cli/2.17.4" },
            ],
            context: "pel-breakglass is the emergency account. Its use is logged in the emergency access register.",
            verify: { result: "unverified", message: "Emergency access register: no entry for 24 November. Nobody on the cloud team used the account." },
            answer: "esc",
            why: "The rule fired correctly, and nothing allows it: the emergency account, no register entry, an outside address and a console password for a service user. Escalate.",
          },
          {
            id: "q2", time: "10:14", severity: "Medium", rule: "IAM credential created for Bedrock service user", entity: "r.brennagh (role session)",
            fields: [
              { k: "eventName", v: "CreateAccessKey" },
              { k: "requestParameters.userName", v: "svc-bedrock-grants" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/pel-cloud-admin/r.brennagh` },
              { k: "sourceIPAddress", v: "10.60.1.12" },
            ],
            context: "The rotation job failed on Monday for svc-bedrock-grants, so the key had to be replaced by hand.",
            verify: { result: "confirmed", message: "Change CHG-5512, approved by the cloud lead: manual key replacement for svc-bedrock-grants by r.brennagh, 24 to 25 November." },
            answer: "btp",
            why: "The rule fired correctly on a real new key, and the change record names this admin, this service user and this day. Benign true positive: close, and put CHG-5512 in the notes.",
          },
          {
            id: "q3", time: "11:30", severity: "Medium", rule: "IAM credential created for Bedrock service user", entity: "r.brennagh (role session)",
            fields: [
              { k: "eventName", v: "CreateAccessKey" },
              { k: "requestParameters.userName", v: "svc-library-sync" },
              { k: "userIdentity.arn", v: `arn:aws:sts::${ACCOUNT}:assumed-role/pel-cloud-admin/r.brennagh` },
              { k: "sourceIPAddress", v: "10.60.1.12" },
            ],
            context: "The converted query in the SIEM reads: requestParameters.userName contains \"svc-\". The Sigma file says startswith svc-bedrock-.",
            answer: "fp",
            why: "svc-library-sync never calls Bedrock. The converted query lost the user-name condition, so the rule matched a record it does not describe. False positive: repair the conversion.",
          },
        ],
        fieldNote: "In Sentinel these become the incident classifications True Positive, Benign Positive and False Positive. The change number goes in the closing comment, so the next reader sees why.",
      },
      {
        kind: "portal",
        skin: "azure",
        title: "The Order That Floods the Queue",
        teaches: "Working an incident from a new rule in the SIEM, proving from its logs what really matched, closing it with the right classification, and going back to the rule itself. It practises the end of the second reading on a rule that misfired. On the job, the classification you choose decides whether anyone repairs the rule.",
        hints: [
          "Start in the incident queue and pick by owner, status and alert count together. Inside the incident, the Logs button shows the records behind it.",
          "Read the source address column of the matched row. A service name there means AWS made the call on someone's behalf, so ask whether the rule's logic or the activity is at fault.",
        ],
        primer: {
          title: "Three labels, and where the fix goes",
          fold: true,
          points: [
            "**True positive**: the rule caught what it describes, and nobody allowed it.",
            "**Benign positive**: the rule caught what it describes, and the activity is allowed.",
            "**False positive, incorrect alert logic**: the rule matched something it was never meant to describe. The rule needs repair.",
            "When an AWS service calls on your behalf, CloudTrail writes the service's name, such as `cloudformation.amazonaws.com`, in `sourceIPAddress` and in `userIdentity.invokedBy`.",
          ],
          example: {
            label: "Worked example (another rule)",
            lines: [
              "Rule: S3 bucket policy changed by anyone but the storage team.",
              "It fires on a GetBucketPolicy read, because the query matched every event name containing BucketPolicy: incorrect alert logic.",
            ],
          },
        },
        prompt: "Tuesday 24 November, 08:40. A rule went live on Friday and the queue is full. You have the workspace open. Work it the way Ngozi would, all the way back to the rule.",
        product: "Cloud portal",
        resource: "pel-sentinel",
        tenant: "pellham.example",
        home: "overview",
        menu: [
          { items: [{ id: "overview", label: "Overview" }, { id: "logs", label: "Logs" }] },
          { group: "Threat management", items: [{ id: "incidents", label: "Incidents" }, { id: "hunting", label: "Hunting" }] },
          { group: "Configuration", items: [{ id: "analytics", label: "Analytics" }, { id: "automation", label: "Automation" }, { id: "connectors", label: "Data connectors" }] },
        ],
        pages: {
          overview: { heading: "Overview", tiles: [{ label: "Events", value: "2.3M" }, { label: "Alerts", value: "61" }, { label: "Open incidents", value: "4" }], note: "Everything in the last 24 hours." },
          logs: { heading: "Logs", query: "// Open a query from an incident: it arrives scoped to that incident's time and entities", note: "Tables: AWSCloudTrail, CommonSecurityLog, SigninLogs, SecurityIncident" },
          incidents: {
            heading: "Incidents",
            commands: [{ id: "create", label: "Create incident" }, { id: "actions", label: "Actions" }],
            tiles: [{ label: "Open incidents", value: "4" }, { label: "New incidents", value: "3" }, { label: "Active incidents", value: "1" }],
            filters: ["Severity : All", "Status : 2 selected", "Owner : All"],
            table: {
              columns: ["Severity", "Incident ID", "Title", "Alerts", "Owner", "Status", "Tactics"],
              rows: [
                { id: "5203", tone: "medium", record: "5203", cells: ["Medium", "5203", "Bedrock call from outside the campus network", "46", "Unassigned", "New", "Initial Access"] },
                { id: "5201", tone: "medium", record: "5201", cells: ["Medium", "5201", "Sign-in from a new country for a staff account", "2", "D. Quaye", "Active", "Initial Access"] },
                { id: "5198", tone: "low", record: "5198", cells: ["Low", "5198", "Mass download from the theses archive", "1", "Unassigned", "New", "Collection"] },
                { id: "5196", tone: "low", record: "5196", cells: ["Low", "5196", "Rare application consent", "1", "Unassigned", "New", "Persistence"] },
              ],
            },
          },
          hunting: { heading: "Hunting", note: "Proactive queries. Nothing here is assigned to you this morning." },
          analytics: {
            heading: "Analytics",
            commands: [{ id: "createrule", label: "Create" }, { id: "enable", label: "Enable" }, { id: "disable", label: "Disable" }],
            note: "Build notes for the guardrail rule, from the repository: 1 read 14 days of real records, 2 single event, 3 selection on DeleteGuardrail, 4 excluded the pipeline's CreateGuardrail only, 5 sandbox deletion fired, pipeline run stayed quiet, 6 title and tags written, enabled.",
            table: {
              columns: ["Severity", "Name", "Rule type", "Status", "Last modified"],
              rows: [
                { id: "ar-outside", cells: ["Medium", "Bedrock call from outside the campus network", "Scheduled", "Enabled", "Fri 20 Nov"] },
                { id: "ar-guardrail", cells: ["High", "Bedrock guardrail deleted", "Scheduled", "Enabled", "Mon 16 Nov"] },
                { id: "ar-probing", cells: ["High", "Bedrock model probing by one key", "Scheduled", "Enabled", "Wed 18 Nov"] },
                { id: "ar-newcountry", cells: ["Medium", "Sign-in from a new country for a staff account", "Scheduled", "Enabled", "Tue 3 Nov"] },
              ],
            },
          },
          automation: { heading: "Automation", note: "Automation rules and playbooks." },
          connectors: { heading: "Data connectors", note: "Amazon Web Services (CloudTrail via S3), Zscaler, Microsoft Entra ID." },
        },
        records: {
          "5203": {
            id: "5203",
            title: "Bedrock call from outside the campus network",
            strip: [
              { field: "severity", label: "Severity", value: "Medium", tone: "medium", options: ["High", "Medium", "Low", "Informational"] },
              { field: "status", label: "Status", value: "New", options: ["New", "Active", "Closed"] },
              { field: "owner", label: "Owner", value: "Unassigned", options: ["Assign to me", "D. Quaye", "Unassigned"] },
            ],
            facts: [
              ["Analytics rule", "Bedrock call from outside the campus network"],
              ["Rule query", "AWSCloudTrail | where EventSource == \"bedrock.amazonaws.com\" | where SourceIpAddress !startswith \"10.\""],
              ["Creation time", "Tue 24 Nov 08:03"],
              ["Query frequency and period", "5 minutes, 5 minutes"],
              ["Pipeline runs in the window", "pipeline-run-3307 to pipeline-run-3318, stacks pel-guardrails-*, 08:02 to 08:36"],
            ],
            evidence: [["Events", "46"], ["Alerts", "46"], ["Bookmarks", "0"]],
            entities: [
              { id: "acct", label: `arn:aws:iam::${ACCOUNT}:role/pel-iac-deploy`, type: "Account", seen: "46 alerts" },
              { id: "app", label: "Amazon Bedrock", type: "Cloud application", seen: "46 alerts" },
            ],
            tactics: "Initial Access (1)",
            timeline: [
              { time: "08:03", text: "Bedrock call from outside the campus network (45 more alerts grouped until 08:37)", tone: "medium" },
            ],
            actions: [{ id: "playbook", label: "Run playbook" }, { id: "automation", label: "Create automation rule" }, { id: "team", label: "Create team" }],
            closing: ["True Positive - suspicious activity", "Benign Positive - suspicious but expected", "False Positive - incorrect alert logic", "False Positive - inaccurate data", "Undetermined"],
            logs: {
              query: "AWSCloudTrail\n| where TimeGenerated between (datetime(2026-11-24 08:00) .. datetime(2026-11-24 08:40))\n| where EventSource == \"bedrock.amazonaws.com\"\n| where UserIdentityArn has \"pel-iac-deploy\"\n| summarize Records = count() by EventName, SourceIpAddress, UserIdentityInvokedBy",
              columns: ["EventName", "SourceIpAddress", "UserIdentityInvokedBy", "Records"],
              rows: [
                { id: "l1", cells: ["ListGuardrails", "10.60.8.14", "", "52"] },
                { id: "l2", cells: ["UpdateGuardrail", "cloudformation.amazonaws.com", "cloudformation.amazonaws.com", "46"] },
                { id: "l3", cells: ["GetGuardrail", "10.60.8.15", "", "39"] },
              ],
            },
          },
          "5201": { id: "5201", title: "Sign-in from a new country for a staff account", facts: [["Owner", "D. Quaye"], ["Status", "Active"], ["Note", "Already being worked"]] },
          "5198": { id: "5198", title: "Mass download from the theses archive", facts: [["Owner", "Unassigned"], ["Status", "New"], ["Severity", "Low"]] },
          "5196": { id: "5196", title: "Rare application consent", facts: [["Owner", "Unassigned"], ["Status", "New"], ["Severity", "Low"]] },
        },
        steps: [
          { id: "queue", ask: "Get to the work queue.", hint: "Threat management, in the menu on the left.", target: "menu:incidents", why: "Alerts are grouped into incidents. The incident grid is where the work starts." },
          { id: "pick", ask: "Open the incident that holds most of the night's alerts.", hint: "Read the Alerts, Owner and Status columns together.", target: "row:5203", why: "46 alerts, New and Unassigned. One rule produced almost all of the queue." },
          { id: "own", ask: "Make it yours.", hint: "The Owner drop-down in the details pane.", target: "set:owner:Assign to me", why: "Ownership first, so nobody works it twice." },
          { id: "full", ask: "Open the whole incident.", hint: "A button at the bottom of the details pane.", target: "action:full", why: "The full page holds the rule's query, the pipeline runs in the window and the Logs button." },
          { id: "logs", ask: "Open the records behind the alert.", hint: "The bar under the incident title.", target: "action:logs", why: "Logs opens scoped to the incident's minutes and identity." },
          { id: "row", ask: "Select the record the rule matched.", hint: "The rule keeps any source that does not start with 10.", target: "row:l2", why: "46 UpdateGuardrail records, the same number as the alerts, and the source is cloudformation.amazonaws.com: AWS made each call for one of the pipeline's stacks. The rule read a service name as an outside address." },
          { id: "bookmark", ask: "Keep that record with the incident.", hint: "Under the results.", target: "action:bookmark", why: "The bookmark puts the proof on the incident, so the person who repairs the rule sees it." },
          { id: "close", ask: "Close the incident.", hint: "The Status drop-down.", target: "set:status:Closed", why: "Closing asks what this was." },
          { id: "class", ask: "Choose the classification.", hint: "Ask whether the rule described this activity correctly in the first place.", target: "set:classification:False Positive - incorrect alert logic", why: "The pipeline runs were planned, and the rule matched them only because its logic treats any non-10 source as outside. The logic is at fault, so the label points the team at the rule." },
          { id: "analytics", ask: "Go to where the rules live.", hint: "Configuration, in the menu.", target: "menu:analytics", why: "The analytics list holds every scheduled rule." },
          { id: "rule", ask: "Select the rule that needs repair.", hint: "Its name is the incident's title.", target: "row:ar-outside", why: "Open it in the rule wizard and keep only records whose source is an address: skip rows where UserIdentityInvokedBy is set. Then test it: a stack deploy must stay quiet, a call from a test address outside must fire." },
        ],
        traps: {
          "row:5201": "5201 already has an owner and is Active. Pick the incident nobody is working.",
          "set:classification:True Positive - suspicious activity": "Nothing outside the campus touched Bedrock in this incident: the matched call was made by CloudFormation for Pellham's own pipeline.",
          "set:classification:Benign Positive - suspicious but expected": "That label says the rule described the activity correctly. Here the rule took a service name for an outside address, which is a fault in its logic.",
          "set:classification:False Positive - inaccurate data": "The records are accurate: CloudTrail wrote exactly what happened. The rule read them wrongly.",
          "set:classification:Undetermined": "The bookmarked record settles it. Undetermined is for cases you could not resolve.",
          "set:severity:Low": "A lower severity keeps the flood, only quieter. The rule is what needs changing.",
          "action:automation": "An automation rule that closes these incidents hides the fault. The rule would keep matching every stack deploy.",
          "action:disable": "Disabling the rule empties the queue and leaves campus Bedrock unwatched. Repair the logic, then test it.",
          "row:l1": "These calls came from a campus runner address, 10.60.8.14, so the rule never matched them.",
          "row:l3": "These calls came from a campus runner address, 10.60.8.15, so the rule never matched them.",
        },
        lesson: "A standing order that fires on the wrong thing is repaired, not muted. Prove the misfire from the matched record, close with the label that names the rule as the fault, then fix the rule and test it both ways.",
        fieldNote: "In Sentinel a classification of False Positive - incorrect alert logic is counted per rule in the SOC efficiency workbook, which is how detection engineers find the rules that need repair.",
      },
    ],

    // ── Reading 3: sequences and the silent rule ──
    "airule-r3": [
      {
        kind: "reader",
        title: "Read Two Correlation Rules",
        teaches: "Reading Sigma correlation rules: the type, the rules they refer to, the group-by field that ties the steps to one actor or source, and the timespan. It practises the first part of the third reading on two other Pellham rules. On the job this is how a rule that needs more than one record is written and reviewed.",
        hints: [
          "Each rule starts at its title line. The type line says what kind of correlation it is, and the lines under group-by name the field every step must share.",
          "Only one of the two rules lists two rules of its own, and only its type cares which came first. The window is a number with a unit letter.",
        ],
        primer: {
          title: "Rules about rules",
          fold: true,
          points: [
            "A correlation rule refers to ordinary rules by name and adds a **type**, **group-by** and **timespan**.",
            "Counting types count matching events or distinct values of a field. Temporal types need several listed rules to match in the window.",
            "The group-by field must have the same value in every step, or the steps belong to different stories.",
            "A timespan is a number and a unit: `s`, `m`, `h` or `d`.",
          ],
          example: {
            label: "Worked example (a mail rule, not in the lab)",
            lines: [
              "`type: event_count`, `rules: - mail_rule_created`, `group-by: - mailbox`, `timespan: 10m`, `condition: gte: 5`",
              "Five or more inbox rules created in one mailbox within ten minutes.",
            ],
          },
        },
        prompt: "Ngozi wrote two correlation rules this week. Read them, then answer from the file.",
        source: "pel_correlations.yml · Pellham detection repository",
        lines: [
          "title: Pellham Bedrock Model Probing By One Key",
          "correlation:",
          "    type: value_count",
          "    rules:",
          "        - pel_bedrock_access_denied",
          "    group-by:",
          "        - userIdentity.accessKeyId",
          "    timespan: 15m",
          "    condition:",
          "        gte: 8",
          "        field: requestParameters.modelId",
          "level: high",
          "---",
          "title: Pellham Console Sign-In Without MFA Then Guardrail Deleted",
          "correlation:",
          "    type: temporal_ordered",
          "    rules:",
          "        - pel_aws_console_login_no_mfa",
          "        - pel_bedrock_guardrail_deleted",
          "    group-by:",
          "        - sourceIPAddress",
          "    timespan: 2h",
          "level: high",
        ],
        notes: {
          0: "The first rule's title.",
          4: "The one ordinary rule the first correlation counts over.",
          9: "The number the distinct count must reach.",
          12: "Three dashes separate two documents in one YAML file.",
          13: "The second rule's title.",
          17: "The first step of the second rule.",
          18: "The second step of the second rule.",
        },
        objectives: [
          { id: "o1", type: "value", answer: ["requestParameters.modelId"], task: "The first rule counts distinct values of one field. Type that field.", hint: "Look under condition in the first rule.", why: "requestParameters.modelId: eight or more different models from one key in the window." },
          { id: "o2", type: "line", answer: [15], task: "Tap the line that would have to change if the two steps of the second rule could happen in either order.", hint: "The second rule's type.", why: "temporal_ordered needs the listed rules in the listed order. A sign-in after the deletion is not this story." },
          { id: "o3", type: "line", answer: [20], task: "Tap the line that ties both steps of the second rule to one source.", hint: "Under group-by in the second rule.", why: "sourceIPAddress must be the same in the sign-in and the deletion. Sigma uses the original CloudTrail field names." },
          { id: "o4", type: "value", answer: ["15m"], task: "Type the first rule's window exactly as the file writes it.", hint: "A number followed by a unit letter.", why: "15m is fifteen minutes. The same window could be written in seconds as 900s." },
        ],
        lesson: "A correlation rule is a sentence about other rules: which ones, how many or in what order, sharing which field, within how long. Read the type first, because it decides whether order matters.",
        fieldNote: "pySigma converts correlation rules into the SIEM's own joins: in KQL a temporal_ordered rule becomes a join on the group-by field with a check that the first step's time is earlier.",
      },
      {
        kind: "hunt",
        title: "Why Does the Query Return Nothing?",
        teaches: "Building a KQL query on the Sentinel CloudTrail table and seeing what three common mistakes really return: a display name instead of the stored value, the wrong letter case, and a raw field name the parser renamed. It practises the silent-rule checklist of the third reading on a draft IAM rule. On the job these are the first things to check when a rule is quiet.",
        hints: [
          "Each wrong line here returns something: nothing at all, an error, or too much. Read the result and the message before you move on.",
          "The table stores the full service value and the exact event name with its capitals, under renamed column names that start with a capital letter.",
        ],
        primer: {
          title: "The table is not the raw record",
          fold: true,
          points: [
            "Sentinel's `AWSCloudTrail` renames the raw fields: `eventSource` becomes `EventSource`, `userIdentity.arn` becomes `UserIdentityArn`, `sourceIPAddress` becomes `SourceIpAddress`.",
            "`==` compares letter for letter, capitals included. `=~` ignores case.",
            "`contains` matches any part of a value, so it can catch more than you meant.",
            "`project` keeps only the columns you name, in that order: the ones an analyst will read.",
          ],
          example: {
            label: "A short query on another table",
            lines: [
              "`SigninLogs`",
              "`| where ResultType == \"50126\"`",
              "`| project TimeGenerated, UserPrincipalName, IPAddress`",
            ],
          },
        },
        prompt: "A colleague's draft rule, \"IAM role policy deleted\", returned nothing in Wednesday's test, although the cloud team deleted role policies that day. Ngozi asks you to rebuild the draft's query a line at a time. Every result you see is what that line really returns.",
        language: "KQL",
        console: "Logs",
        start: "AWSCloudTrail",
        goal: "every role policy deletion, with who did it and from where",
        tables: [
          {
            name: "AWSCloudTrail",
            note: "CloudTrail records in Sentinel, Wed 25 Nov 2026 (UTC).",
            columns: ["TimeGenerated", "EventSource", "EventName", "EventTypeName", "UserIdentityArn", "SourceIpAddress"],
            rows: [
              ["09:02:11", "bedrock.amazonaws.com", "InvokeModel", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-course-tutor/app-01`, "10.60.12.40"],
              ["09:14:37", "iam.amazonaws.com", "PutRolePolicy", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-iac-deploy/pipeline-run-3330`, "10.60.8.14"],
              ["09:40:02", "iam.amazonaws.com", "DeleteRolePolicy", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-research-admin/l.varkonyi`, "203.0.113.71"],
              ["10:05:48", "iam.amazonaws.com", "CreateAccessKey", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-key-rotation/rotation-8840`, "10.60.1.20"],
              ["10:31:15", "iam.amazonaws.com", "DeleteRolePolicy", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-research-admin/l.varkonyi`, "203.0.113.71"],
              ["11:02:30", "iam.amazonaws.com", "GetRolePolicy", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-audit-reader/m.petrakis`, "10.60.1.31"],
              ["11:47:09", "iam.amazonaws.com", "DeleteRolePolicy", "AwsApiCall", `arn:aws:sts::${ACCOUNT}:assumed-role/pel-iac-deploy/pipeline-run-3335`, "10.60.8.15"],
            ],
          },
        ],
        rungs: [
          {
            id: "source", ask: "Line 2: keep the IAM records.",
            choices: [
              { id: "a", text: "| where EventSource == \"IAM\"", why: "No rows. IAM is what people call the service; the value CloudTrail stores is a full service host name.", apply: { op: "where", col: "EventSource", test: "eq", value: "IAM" } },
              { id: "b", text: "| where eventSource == \"iam.amazonaws.com\"", why: "The console cannot resolve eventSource: that is the raw record's name. In this table the column starts with a capital letter.", apply: { op: "where", col: "eventSource", test: "eq", value: "iam.amazonaws.com" } },
              { id: "c", text: "| where EventSource == \"iam.amazonaws.com\"", right: true, why: "Six IAM records remain: the exact stored value, under the renamed column.", apply: { op: "where", col: "EventSource", test: "eq", value: "iam.amazonaws.com" } },
            ],
          },
          {
            id: "name", ask: "Line 3: keep the role policy deletions.",
            choices: [
              { id: "a", text: "| where EventName == \"Deleterolepolicy\"", why: "No rows. == compares letter for letter, and CloudTrail writes each word of the name with a capital: this is how a rule goes silent without an error.", apply: { op: "where", col: "EventName", test: "eq", value: "Deleterolepolicy" } },
              { id: "b", text: "| where EventName contains \"RolePolicy\"", why: "Five rows: the pipeline's PutRolePolicy and the auditor's GetRolePolicy come back too. contains matches any part of the name, so the rule would alert on every read and every deploy.", apply: { op: "where", col: "EventName", test: "has", value: "RolePolicy" } },
              { id: "c", text: "| where EventName == \"DeleteRolePolicy\"", right: true, why: "Three deletions: two by one research session from an outside address, one by a pipeline run from a campus runner.", apply: { op: "where", col: "EventName", test: "eq", value: "DeleteRolePolicy" } },
            ],
          },
          {
            id: "show", ask: "Line 4: show the columns the alert needs: when, who and from where.",
            choices: [
              { id: "a", text: "| project TimeGenerated, userIdentity.arn, sourceIPAddress", why: "The console cannot resolve userIdentity.arn. Raw names again: the parser renamed them.", apply: { op: "project", cols: ["TimeGenerated", "userIdentity.arn", "sourceIPAddress"] } },
              { id: "b", text: "| project TimeGenerated, EventSource, EventTypeName", why: "Three rows that say nothing a reader needs: the same service and the same event type on every line.", apply: { op: "project", cols: ["TimeGenerated", "EventSource", "EventTypeName"] } },
              { id: "c", text: "| project TimeGenerated, UserIdentityArn, SourceIpAddress", right: true, why: "Three rows, each with the identity and the address. That is what the alert title and the analyst need.", apply: { op: "project", cols: ["TimeGenerated", "UserIdentityArn", "SourceIpAddress"] } },
            ],
          },
        ],
        expect: 3,
        lesson: "A query that is wrong rarely errors. The display name and the lower-case name return nothing, quietly, and contains returns too much. Write the stored value exactly, under the column name the parser gave it.",
        fieldNote: "Before trusting a quiet rule, run its query by hand with the last filter removed, one clause at a time. The clause after which the rows vanish is the one to read.",
      },
    ],

    // ── Drill before the boss question: is it logged at all? ──
    "airule-q3": [
      {
        kind: "trace",
        title: "Is It Logged at All?",
        teaches: "Debugging a rule that never fires in the right order: find the clause that empties the result, check whether the trail records the event at all, then check that the schedule sees a known-bad test. It practises the silent-rule checklist of the third reading on a Lambda rule. On the job this saves hours of rewriting a query that was never the problem.",
        hints: [
          "Start with the clause counts: the row count before a clause shows whether it had anything to filter. Then read the trail's selector settings row by row.",
          "For the last step, compare each run's window with the test call's own time, and remember when the record actually reached the workspace.",
        ],
        primer: {
          title: "Silence has a short list of causes",
          fold: true,
          points: [
            "Management events are in a default trail. **Data events** (object reads, function runs) are written only for resource types a selector names.",
            "A scheduled rule looks back over a fixed window. A record that arrives after the run that covered its time is never seen by any run.",
            "Only a known-bad test proves a rule works: do the action, then watch for the alert.",
          ],
          example: {
            label: "Worked example (another service)",
            lines: [
              "A rule on DynamoDB GetItem returns nothing for a month.",
              "The trail has no DynamoDB data selector: GetItem was never recorded. Add the selector, then test.",
            ],
          },
        },
        prompt: "Ngozi's rule \"Grading function run from outside the campus\" has returned nothing for 14 days, yet the course-tutor grading function runs all day. Work out why, one step at a time.",
        lead: "Rule on Lambda Invoke of pel-grading-fn, silent for 14 days. Known-bad test after the fix: one Invoke at 10:02:40 UTC, record in the workspace at 10:09:40 UTC.",
        steps: [
          {
            id: "s1",
            ask: "Ngozi ran the rule's query by hand, one clause at a time. Find the clause after which nothing is left.",
            source: "Rule query, clause by clause · 14 days",
            columns: ["Clause", "Rows after it"],
            rows: [
              ["AWSCloudTrail", "1,284,330"],
              ["| where EventSource == \"lambda.amazonaws.com\"", "314"],
              ["| where EventName == \"Invoke\"", "0"],
              ["| where SourceIpAddress !startswith \"10.\"", "0"],
            ],
            answer: 2,
            why: "Lambda records arrive, 314 of them, but none is an Invoke. The address clause is not the cause: it had nothing left to filter.",
            learned: "No Invoke record at all in 14 days",
          },
          {
            id: "s2",
            ask: "Before touching the query, check what the trail records. Find the setting that explains the empty search.",
            source: "Trail pel-org-trail · event selectors",
            columns: ["Selector", "Resource type", "Setting"],
            rows: [
              ["Management events", "All", "Read and write"],
              ["Data events", "AWS::S3::Object", "arn:aws:s3:::pel-exam-scripts/"],
              ["Data events", "AWS::Lambda::Function", "Not selected"],
              ["Network activity events", "-", "Not selected"],
            ],
            answer: 2,
            why: "Running a function is a data event. With no Lambda data selector, CloudTrail never writes an Invoke record, so no query can find one.",
            learned: "Lambda data events were never selected",
          },
          {
            id: "s3",
            ask: "The cloud team added the selector and Ngozi ran a known-bad test. Which run's window covered the test call's time, yet ran before the record had arrived?",
            source: "Rule runs after the fix",
            columns: ["Run at", "Lookback", "Rows returned"],
            rows: [
              ["10:05", "5 minutes", "0"],
              ["10:10", "5 minutes", "0"],
              ["10:15", "5 minutes", "0"],
              ["10:25", "30 minutes", "1"],
            ],
            answer: 0,
            why: "The 10:05 run covered 10:00 to 10:05, which holds 10:02:40, but the record only arrived at 10:09:40. The 10:10 run looked back only to 10:05, after the call's own time. A longer lookback let the 10:25 run see it.",
            learned: "The short lookback missed the late record",
          },
        ],
        fieldNote: "In AWS the selectors are in the trail's settings under Data events (aws cloudtrail get-event-selectors). In Sentinel, compare TimeGenerated with ingestion_time() to measure how late records arrive before you set a rule's lookback.",
      },
    ],
  },
};

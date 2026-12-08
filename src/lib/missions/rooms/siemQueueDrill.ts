/**
 * Room "siem-queue-drill": a Field Drill. One environment (NexaCorp's Sentinel
 * workspace on a Monday morning, dataset "siem-queue-drill",
 * src/lib/missions/datasets/siemQueueDrill.ts), ten consecutive one-fact steps, no
 * teaching readings. The skill (an alert queue, KQL's filter, scope and summarize)
 * was taught in "siem-fundamentals"; this is speed with accuracy on it.
 *
 *   m1  the queue: how many incidents, which are still New       (fields, kql)
 *   m2  first pick: the High one, its alerts                      (fields, fields)
 *   m3  behind it: the spraying address, the account it got into  (kql, fields)
 *   m4  how it failed: the main error code, how many accounts     (fields, fields)
 *   m5  the noise: the loudest rule, the false-positive closures  (kql, fields)
 *
 * KQL steps are graded on the visible AND the shadow copy of the workspace;
 * missions.integrity.test.ts and siemQueueDrill.test.ts check both.
 */
import type { MissionTask } from "../types";

const MENTOR = "Priya Raman, SOC Shift Lead, NexaCorp";
const DATASET = "siem-queue-drill";
const LATEST = "SecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber";

export const SIEM_QUEUE_DRILL_M1: MissionTask = {
  type: "mission",
  id: "siem-queue-drill-m1",
  heading: "The Queue",
  mentor: MENTOR,
  dataset: DATASET,
  story: "Priya: \"Before anyone picks anything up: how big is the weekend's pile, and what is still untouched?\"",
  objective: "Count the weekend's incidents and list the ones nobody has picked up.",
  steps: [
    {
      kind: "fields", id: "incident-count", xp: 20,
      prompt: "How many **different incidents** does the SecurityIncident table hold?",
      fields: [{
        id: "n", label: "Incidents", format: "int", accept: ["32"], tolerance: 0,
        coach: "SecurityIncident writes a new row every time an incident changes. Count distinct IncidentNumber values, not rows.",
        traps: [{ value: "113", say: "113 is the number of rows. Each incident has a row for its creation, for each alert added, and for each change of status: count each IncidentNumber once." }],
      }],
      hint: "`dcount()` counts different values; `count()` counts rows.",
      where: "`SecurityIncident | summarize dcount(IncidentNumber)` in the workspace panel.",
      worked: "```\nSecurityIncident\n| summarize dcount(IncidentNumber)\n```\n**32** incidents in 113 rows.",
      debrief: "SecurityIncident is a change log, not a list: created, alert added, assigned, closed and reopened are all separate rows. Any question about incidents starts by collapsing it to one row per IncidentNumber.",
    },
    {
      kind: "kql", id: "still-new", xp: 20,
      prompt: "Write the query: **which incidents are still New right now?** Return their IncidentNumber.",
      focusTables: ["SecurityIncident"],
      starter: "SecurityIncident\n",
      hint: "Every incident had a New row once. Take each incident's LATEST row first, then filter on Status.",
      where: "`summarize arg_max(TimeGenerated, *) by IncidentNumber` keeps the newest row of each incident with all its columns. Then `where Status == \"New\"` and `distinct IncidentNumber`.",
      answer: {
        reference: [`${LATEST}\n| where Status == "New"\n| distinct IncidentNumber`, `${LATEST}\n| where Status == "New"\n| project IncidentNumber`],
        mode: "values", keys: ["IncidentNumber"],
        traps: [
          { ifQuery: "^(?![\\s\\S]*arg_max)", say: "Without taking each incident's latest row you are reading history: every incident was New when it was created. Collapse to the newest row per IncidentNumber first." },
          { ifRowsMoreThan: 12, say: "Far too many: your query still includes incidents that were New once and have since been assigned or closed." },
        ],
      },
      worked: "```\nSecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status == \"New\"\n| distinct IncidentNumber\n```\nSix incidents: **4829, 4831, 4835, 4838, 4840, 4841**. Without `arg_max` the filter returns all 32, because each one started as New.",
      debrief: "`arg_max(TimeGenerated, *) by IncidentNumber` is the first line of almost every SecurityIncident query. It turns the change log into the queue as it stands now.",
    },
  ],
};

export const SIEM_QUEUE_DRILL_M2: MissionTask = {
  type: "mission",
  id: "siem-queue-drill-m2",
  heading: "First Pick",
  mentor: MENTOR,
  dataset: DATASET,
  story: "Priya: \"Highest severity first. Which one, and how much is in it?\"",
  objective: "Name the High-severity incident still waiting and count its alerts.",
  steps: [
    {
      kind: "fields", id: "high-new", xp: 20,
      prompt: "Which incident is **High** severity and still **New**? Its IncidentNumber.",
      fields: [{
        id: "num", label: "IncidentNumber", format: "int", accept: ["4835"], tolerance: 0,
        coach: "Take the latest row per incident, then keep Severity High and Status New.",
        traps: [{ value: "4826", say: "4826 is High too, but its latest row is Active with an owner (Tomas Brandvold): someone is already on it." }],
      }],
      hint: "Add a Severity filter to the query from the previous step.",
      where: "`SecurityIncident | summarize arg_max(TimeGenerated, *) by IncidentNumber | where Severity == \"High\" | project IncidentNumber, Status, Owner.assignedTo, Title`",
      worked: "```\nSecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Severity == \"High\"\n| project IncidentNumber, Status, Owner.assignedTo, Title\n```\nTwo High incidents: 4826 (Active, Tomas Brandvold, Credential added to an application) and **4835** (New, no owner, Password spray against Entra ID accounts).",
      debrief: "Severity sorts the queue, status and owner filter it. A High incident that already has an owner is covered; the one with no owner since Sunday night is the gap.",
    },
    {
      kind: "fields", id: "alert-count", xp: 20,
      prompt: "How many **alerts** are grouped in that incident now?",
      fields: [{
        id: "n", label: "Alerts", format: "int", accept: ["3"], tolerance: 0,
        coach: "Read the incident's latest row: AdditionalData.alertsCount, or the length of AlertIds.",
        traps: [{ value: "1", say: "1 is the count on the incident's FIRST row. Alerts were added afterwards; read the latest row." }],
      }],
      hint: "AdditionalData is a dynamic column: reach inside with a dot, AdditionalData.alertsCount.",
      where: "Start from the incident you picked: `SecurityIncident | where IncidentNumber == <your incident> | summarize arg_max(TimeGenerated, *) | project AdditionalData.alertsCount, array_length(AlertIds)`",
      worked: "```\nSecurityIncident\n| where IncidentNumber == 4835\n| summarize arg_max(TimeGenerated, *)\n| project AdditionalData.alertsCount, array_length(AlertIds)\n```\n**3** alerts (both columns agree). The incident's rows show them arriving one by one after 23:20 on Sunday.",
      debrief: "An incident grows while its rule keeps firing. The alert count and the AlertIds list on the latest row are the incident as it is now; the earlier rows are how it got there.",
    },
  ],
};

export const SIEM_QUEUE_DRILL_M3: MissionTask = {
  type: "mission",
  id: "siem-queue-drill-m3",
  heading: "Behind the Incident",
  mentor: MENTOR,
  dataset: DATASET,
  story: "Priya: \"A spray alert means one address against many accounts. Find the address in the sign-in logs, then tell me if it got in anywhere.\"",
  objective: "Find the address that failed against the most accounts and the account it signed in to.",
  steps: [
    {
      kind: "kql", id: "spray-ip", xp: 20,
      prompt: "Write the query: **which address failed to sign in to the most different accounts?** Return that one address.",
      focusTables: ["SigninLogs"],
      starter: "SigninLogs\n",
      hint: "Failures only, then count DIFFERENT accounts per address, then keep the top one.",
      where: "`ResultType` is a string: success is `\"0\"`. `dcount(UserPrincipalName)` per `IPAddress`, then `top 1 by` that count, then `project IPAddress`.",
      answer: {
        reference: [
          "SigninLogs\n| where ResultType != \"0\"\n| summarize Accounts = dcount(UserPrincipalName) by IPAddress\n| top 1 by Accounts\n| project IPAddress",
          "SigninLogs\n| where ResultType != \"0\"\n| summarize Accounts = dcount(UserPrincipalName) by IPAddress\n| sort by Accounts desc\n| take 1\n| project IPAddress",
        ],
        mode: "values", keys: ["IPAddress"],
        traps: [
          { ifQuery: "^(?![\\s\\S]*ResultType)", say: "Your query counts successful sign-ins too, so the office NAT wins: everyone signs in through it. Keep failures only (ResultType is not \"0\")." },
          { ifQuery: "count\\(\\)\\s*by\\s+IPAddress", say: "`count()` counts sign-in attempts. The question is how many DIFFERENT accounts each address failed against: use `dcount(UserPrincipalName)`." },
          { ifRowsMoreThan: 1, say: "Return only the top address." },
        ],
      },
      worked: "```\nSigninLogs\n| where ResultType != \"0\"\n| summarize Accounts = dcount(UserPrincipalName) by IPAddress\n| top 1 by Accounts\n| project IPAddress\n```\n**203.0.113.58**: 23 different accounts, one attempt each, on Sunday from 23:12. Second is the office NAT 198.51.100.10 with 11, the Monday shift change.",
      debrief: "A spray is breadth, not volume: one attempt per account across many accounts. `dcount(UserPrincipalName) by IPAddress` measures exactly that, and a shared NAT that many people use honestly will always rank high, so read the second place too.",
    },
    {
      kind: "fields", id: "spray-victim", xp: 20,
      prompt: "Which account did that address **sign in to successfully**?",
      fields: [{
        id: "acct", label: "Account (UPN)", format: "account", accept: ["r.lindqvist@nexacorp.example", "r.lindqvist"],
        coach: "Same address, ResultType \"0\".",
        traps: [{ value: "w.castillo@nexacorp.example", say: "w.castillo is the last account it FAILED against. Look for the success." }],
      }],
      hint: "Filter SigninLogs on the address and on success.",
      where: "`SigninLogs | where IPAddress == \"<the address from the last step>\" and ResultType == \"0\" | project TimeGenerated, UserPrincipalName, AuthenticationRequirement`",
      worked: "```\nSigninLogs\n| where IPAddress == \"203.0.113.58\" and ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, AuthenticationRequirement\n```\n**r.lindqvist@nexacorp.example** at 23:38:21 on Sunday, with singleFactorAuthentication: a password alone was enough.",
      debrief: "This is what turns a noisy spray into an incident: one success. The account needs its sessions revoked and its password reset, and the reason a single factor was accepted needs its own ticket.",
    },
  ],
};

export const SIEM_QUEUE_DRILL_M4: MissionTask = {
  type: "mission",
  id: "siem-queue-drill-m4",
  heading: "How It Failed",
  mentor: MENTOR,
  dataset: DATASET,
  story: "Priya: \"Two numbers for the ticket: what Entra said to most of those attempts, and how many accounts the address tried in all.\"",
  objective: "Read the spray's main failure code and the number of accounts it tried.",
  steps: [
    {
      kind: "fields", id: "result-code", xp: 20,
      prompt: "Which **ResultType** appears most often among that address's failed sign-ins?",
      fields: [{
        id: "code", label: "ResultType", format: "text", accept: ["50126"],
        coach: "Count that address's sign-ins by ResultType.",
        traps: [
          { value: "50053", say: "50053 (blocked: Entra refused the address itself) appears three times. Another code appears far more often." },
          { value: "50034", say: "50034 (the user does not exist) is the guessed names that are not NexaCorp accounts: three of them. Another code appears far more often." },
          { value: "0", say: "0 is success, and there is only one. The question is about the failures." },
        ],
      }],
      hint: "summarize count() by ResultType, for that one address.",
      where: "`SigninLogs | where IPAddress == \"<the spray address>\" | summarize count() by ResultType, ResultDescription`",
      worked: "```\nSigninLogs\n| where IPAddress == \"203.0.113.58\"\n| summarize count() by ResultType, ResultDescription\n```\n**50126** (invalid username or password) 17 times, 50053 (blocked, malicious address) 3, 50034 (no such user) 3, and one 0.",
      debrief: "50126 is a wrong password for an account that exists: the attacker's name list was mostly right. 50034 shows the guesses that missed. 50053 has two documented causes, a locked account or an address Entra flags for malicious activity, and ResultDescription says which: here ResultDescription names the address, not a locked account: with one attempt per account no account could reach the lockout threshold. The block was intermittent: the success came from the same address.",
    },
    {
      kind: "fields", id: "accounts-tried", xp: 20,
      prompt: "How many **different usernames** (UserPrincipalName values) did that address try in all, failed or not, existing or not?",
      fields: [{
        id: "n", label: "Accounts tried", format: "int", accept: ["24"], tolerance: 0,
        coach: "All of that address's sign-ins, any result: count distinct UserPrincipalName.",
        traps: [{ value: "23", say: "23 is the accounts it FAILED against. It also tried one more, and that one worked." }],
      }],
      hint: "dcount again, without the failure filter.",
      where: "`SigninLogs | where IPAddress == \"<the spray address>\" | summarize dcount(UserPrincipalName)`",
      worked: "```\nSigninLogs\n| where IPAddress == \"203.0.113.58\"\n| summarize dcount(UserPrincipalName)\n```\n**24**: 23 failures and the one success, one attempt per account in 26 minutes.",
      debrief: "Every account on that list needs a look, not just the one that fell: the same list will be tried again with the next password, and the 50126 ones are confirmed valid names.",
    },
  ],
};

export const SIEM_QUEUE_DRILL_M5: MissionTask = {
  type: "mission",
  id: "siem-queue-drill-m5",
  heading: "The Noise",
  mentor: MENTOR,
  dataset: DATASET,
  story: "Priya: \"Last thing, for the tuning meeting: which rule is the loudest, and how many incidents did we close as false positives?\"",
  objective: "Name the analytics rule with the most alerts and count the incidents closed as FalsePositive.",
  steps: [
    {
      kind: "kql", id: "loudest-rule", xp: 20,
      prompt: "Write the query: **which analytics rule produced the most alerts?** Return its AlertName.",
      focusTables: ["SecurityAlert"],
      starter: "SecurityAlert\n",
      hint: "One row per alert in SecurityAlert: count by AlertName, keep the top one.",
      where: "`SecurityAlert | summarize Alerts = count() by AlertName | top 1 by Alerts | project AlertName`",
      answer: {
        reference: [
          "SecurityAlert\n| summarize Alerts = count() by AlertName\n| top 1 by Alerts\n| project AlertName",
          "SecurityAlert\n| summarize Alerts = count() by AlertName\n| sort by Alerts desc\n| take 1\n| project AlertName",
        ],
        mode: "values", keys: ["AlertName"],
        traps: [
          { ifQuery: "SecurityIncident", say: "SecurityIncident counts incidents (or their change rows), and one incident can hold many alerts. The question is alerts: use SecurityAlert." },
          { ifRowsMoreThan: 1, say: "Return only the loudest rule." },
        ],
      },
      worked: "```\nSecurityAlert\n| summarize Alerts = count() by AlertName\n| top 1 by Alerts\n| project AlertName\n```\n**Multiple failed sign-ins for one account**: 39 alerts, more than all the other rules together.",
      debrief: "Alert volume per rule is the first number a tuning meeting wants. A rule that fires often and closes as false positive most of the time costs analyst hours and trains people to close without reading.",
    },
    {
      kind: "fields", id: "fp-closed", xp: 20,
      prompt: "How many incidents are **closed as FalsePositive** right now?",
      fields: [{
        id: "n", label: "Incidents", format: "int", accept: ["13"], tolerance: 0,
        coach: "Latest row per incident, then Status Closed and Classification FalsePositive.",
        traps: [{ value: "14", say: "14 counts rows. One incident was closed as FalsePositive and later reopened: its latest row is Active. Take each incident's latest row first." }],
      }],
      hint: "Back to arg_max: the latest state decides.",
      where: "`SecurityIncident | summarize arg_max(TimeGenerated, *) by IncidentNumber | where Status == \"Closed\" and Classification == \"FalsePositive\" | count`",
      worked: "```\nSecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status == \"Closed\" and Classification == \"FalsePositive\"\n| count\n```\n**13**. Counting rows gives 14: incident 4819 was closed as FalsePositive on Saturday and reopened on Sunday.",
      debrief: "Closures are how the SOC grades its own rules. Eight of the thirteen came from the same lockout rule, all with the same comment: that rule needs a better threshold or an exclusion, and that is the outcome of this drill to bring to the meeting.",
    },
  ],
};

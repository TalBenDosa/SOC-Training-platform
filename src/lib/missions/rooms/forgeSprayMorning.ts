/**
 * Detection Forge, room "forge-spray-morning": a KQL detection for password spraying
 * (ATT&CK T1110.003) over Entra ID sign-ins in Microsoft Sentinel, written on the day the
 * helpdesk reset 64 NexaCorp passwords (dataset "forge-spray-morning").
 *
 *   sx1 study the replay   (fields, with the workspace open: what the purple team's spray looks like)
 *   sx2 write              (kql: the team's spray definition; budget 1 extra address per day)
 *   sx3 tune               (kql: the same detection with a budget of 0)
 *   sx4 sign it off        (report)
 *
 * The grader runs every query on the visible day AND a hidden day (the dataset's shadow copy:
 * other addresses, a spray answered mostly with 50053, a spray with two passwords per account, a
 * spray that gets one account, another carrier address full of 50133). A query passes when its
 * address column holds every spray source and at most `fpBudget` other addresses, on both days.
 */
import type { MissionTask } from "../types";
import { FORGE_SPRAY_FACTS } from "../datasets/forgeSprayMorning";

const MENTOR = "Callum Reyes, Detection Engineering Lead, NexaCorp";

const REFERENCE = `SigninLogs
| summarize Targeted = dcountif(UserPrincipalName, ResultType in ("50126", "50053")),
            GotIn = dcountif(UserPrincipalName, ResultType == "0")
            by IPAddress
| where Targeted >= 10 and GotIn * 5 < Targeted
| project IPAddress, Targeted, GotIn`;

/** The draft most learners write first: every failure counts. Inside the write step's budget, over the tune step's. */
export const SPRAY_ANY_FAILURE = `SigninLogs
| summarize Targeted = dcountif(UserPrincipalName, ResultType != "0"),
            GotIn = dcountif(UserPrincipalName, ResultType == "0")
            by IPAddress
| where Targeted >= 10 and GotIn * 5 < Targeted
| project IPAddress, Targeted, GotIn`;

export const FORGE_SPRAY_STUDY: MissionTask = {
  type: "mission",
  id: "forge-spray-morning-sx1",
  heading: "Read the Replay",
  mentor: MENTOR,
  dataset: "forge-spray-morning",
  story: `NexaCorp's password spray rule was switched off in October: once a month, on the morning the password-age policy catches up with a batch of accounts, people queue for the helpdesk, and the rule paged the on-call analyst forty times before nine. On Tuesday, this month's reset morning, the purple team replayed a spray against 27 real accounts, with the change board's approval, from ${FORGE_SPRAY_FACTS.replayIp} between 06:50 and 07:35 UTC. It was the worst possible morning to do it: the helpdesk reset ${FORGE_SPRAY_FACTS.resets} passwords from 07:00. Callum Reyes wants the detection rebuilt on exactly this day. "If it holds on a reset morning, it holds."`,
  objective: "Query the day's sign-ins and describe the replay and the reset noise around it.",
  artifacts: [{
    id: "replay-ticket", title: "Purple team ticket PT-2026-114", format: "text",
    body: `Exercise: password spray replay (ATT&CK T1110.003), approved by the change board.\nSource: ${FORGE_SPRAY_FACTS.replayIp}\nWindow: 2026-11-17 06:50 to 07:35 UTC\nMethod: one attempt per account with a seasonal password, through the resource owner password credentials (ROPC) flow, single factor.\nTargets: 27 accounts from the staff directory.\nNote: any account that accepts the password is to be reported to IAM and reset the same day.`,
  }],
  steps: [
    {
      kind: "fields", id: "study", xp: 60,
      prompt: "Open the workspace below the form and query **SigninLogs**, **AADNonInteractiveUserSignInLogs** and **AuditLogs**. Answer from your results, not from the ticket.",
      artifactIds: ["replay-ticket"],
      fields: [
        {
          id: "accounts", label: "For how many different accounts did the replay's address get a wrong-password answer (ResultType 50126)?", format: "int", placeholder: "a number",
          accept: [String(FORGE_SPRAY_FACTS.replayWrongPassword)],
          coach: "Filter SigninLogs on the replay address and count distinct UserPrincipalName values per ResultType. The ticket's target count is not the answer: some attempts got another code.",
        },
        {
          id: "weak", label: "Which account accepted the replay's password?", format: "account", placeholder: "user@nexacorp.example",
          accept: [FORGE_SPRAY_FACTS.weak, FORGE_SPRAY_FACTS.weak.split("@")[0]],
          coach: "A sign-in that worked has ResultType \"0\". Only one row from the replay's address has it.",
        },
        {
          id: "locked", label: "A few replay attempts did not get 50126. Which ResultType did they get?", format: "text", placeholder: "a code",
          accept: ["50053", "re:^(aadsts)?50053\\b"],
          coach: "Summarize the replay's rows by ResultType: one code is the wrong password, one is success, and one is neither.",
        },
        {
          id: "resets", label: "How many passwords did the helpdesk reset (AuditLogs)?", format: "int", placeholder: "a number",
          accept: [String(FORGE_SPRAY_FACTS.resets)],
          coach: "AuditLogs records each reset as OperationName \"Reset user password\". Count them.",
        },
        {
          id: "token", label: "Which ResultType carries the failed token refreshes in AADNonInteractiveUserSignInLogs?", format: "text", placeholder: "a code",
          accept: ["50173", "re:^(aadsts)?50173\\b"],
          coach: "Summarize AADNonInteractiveUserSignInLogs by ResultType and ignore \"0\".",
        },
      ],
      hint: "Start every answer with one table and one where: SigninLogs filtered on the replay address, AuditLogs filtered on the reset operation.",
      where: `\`SigninLogs | where IPAddress == "${FORGE_SPRAY_FACTS.replayIp}" | summarize Accounts = dcount(UserPrincipalName) by ResultType\` answers the first and the third; keep only \`ResultType == "0"\` and project UserPrincipalName for the second.\`AuditLogs | where OperationName == "Reset user password" | count\` and \`AADNonInteractiveUserSignInLogs | summarize count() by ResultType\` answer the rest.`,
      worked: `- **${FORGE_SPRAY_FACTS.replayWrongPassword}** accounts answered 50126. The replay touched ${FORGE_SPRAY_FACTS.replayAccounts}: the last 2 answered 50053 and 1 got in.\n- **${FORGE_SPRAY_FACTS.weak}** accepted the seasonal password: a service account signing in with a single factor. That goes to IAM today.\n- **50053**: the account is locked (smart lockout), or Microsoft refused the source address; here ResultDescription says the address was blocked for malicious activity, at the end of the run. Either way the attempt is part of the spray.\n- **${FORGE_SPRAY_FACTS.resets}** resets, by two helpdesk agents between about 07:00 and 08:40.\n- **50173**: a refresh token issued before the reset no longer works. Phones and Outlook retry it again and again.`,
      debrief: "The replay has the spray's shape: one source, many accounts, one try each, almost no success. The reset morning has its own shape: the same accounts fail many times from offices and phones, and then get in. A detection lives in the difference between the two shapes.",
    },
  ],
};

export const FORGE_SPRAY_WRITE: MissionTask = {
  type: "mission",
  id: "forge-spray-morning-sx2",
  heading: "Write: the Team's Spray Definition",
  mentor: MENTOR,
  dataset: "forge-spray-morning",
  story: "Callum writes the use case on the whiteboard: \"A spray is one source address failing to sign in to 10 or more different accounts in a day, where few of those attempts ever turn into a sign-in from that address.\" Under it: \"Budget for the reset morning: one address that is not a spray. The grader has a second day you have not seen.\"",
  objective: "Turn the use case into a KQL query that returns every spray source within a budget of one other address.",
  steps: [
    {
      kind: "kql", id: "write", xp: 100,
      prompt: "Write the detection over **SigninLogs**. **Return one row per source address it flags, with the address in a column.** It passes when the address column holds every spray source of the day, on this day and on the hidden one, and **at most one other address** on each.",
      focusTables: ["SigninLogs"],
      starter: "SigninLogs\n// one row per IPAddress: how many accounts failed from it, how many got in from it\n",
      hint: "One summarize by IPAddress can count two things at once: distinct accounts that failed, and distinct accounts that got in. Then one where for the definition.",
      where: "`dcountif(UserPrincipalName, <failed>)` and `dcountif(UserPrincipalName, ResultType == \"0\")` in the same `summarize ... by IPAddress`. \"Few\" must survive a spray that does get one account in, so do not demand zero; compare the two counts instead, for example fewer than one in five. And decide which codes count as a failed password: 50053 is part of a spray too.",
      answer: {
        reference: [REFERENCE],
        mode: "values", keys: ["IPAddress"], fpBudget: 1,
        traps: [
          { ifQuery: "GotIn\\s*==\\s*0|==\\s*0\\s*$|dcountif\\([^)]*ResultType\\s*==\\s*\"0\"\\)\\s*==\\s*0", say: "A spray that guesses one password right leaves a success from its own address. Requiring zero successes drops the replay itself: compare the successes with the failures instead." },
          { ifRowsMoreThan: 3, say: "Some of your addresses are offices or the VPN: many accounts failed there, but nearly all of them then got in from the same address. The definition's second half is what removes them." },
          { ifQuery: "^(?![\\s\\S]*(50053|!=\\s*\"0\"|!in))", say: "Look at what the accounts the replay did not hit with 50126 got instead. If your query only counts 50126, a spray that Microsoft starts refusing with 50053 can fall under 10." },
        ],
      },
      worked: "```\n" + REFERENCE + "\n```\n`Targeted` counts the accounts that failed with a wrong password (50126) or were refused as locked or from a blocked address (50053). `GotIn` counts the accounts that got in from the same address. The offices, the warehouse and the VPN fail on dozens of accounts after the resets, but almost every one of those accounts then gets in there. The replay gets in once in 27, the second spray never. A draft that counts every failure (`ResultType != \"0\"`) also passes here: it raises one mobile carrier address on each day, inside the budget. The next step takes the budget away.",
      debrief: "The use case has two halves and both carry weight: breadth (many accounts from one source) finds the spray, and the success ratio removes the reset morning, where the same breadth ends in sign-ins. Requiring zero successes would have hidden the one spray that mattered most.",
    },
  ],
};

export const FORGE_SPRAY_TUNE: MissionTask = {
  type: "mission",
  id: "forge-spray-morning-sx3",
  heading: "Tune: No Pages for a Phone Mast",
  mentor: MENTOR,
  dataset: "forge-spray-morning",
  story: "The first draft that went to the night shift paged once on the visible day and once on the hidden one: a mobile carrier address where a dozen phones were asked to sign in again after their owners' resets. Callum: \"That page wakes someone for nothing every reset morning. Budget zero. Same sprays, nothing else.\"",
  objective: "Tune the detection so it returns the spray sources and nothing else, on both days.",
  steps: [
    {
      kind: "kql", id: "tune", xp: 120,
      prompt: "Same table, same output: one row per flagged address. **This time the address column must hold every spray source and no other address**, on this day and on the hidden one. Start from your last query, or from the draft below that counts every failure.",
      focusTables: ["SigninLogs"],
      starter: SPRAY_ANY_FAILURE,
      hint: "Read the carrier address's rows: what did those twelve accounts actually fail with? A password spray fails on passwords.",
      where: "50133 means the session was rejected because the password changed: it is the reset itself, not a guess. Count only the codes a password guess produces: 50126 (wrong password) and 50053 (locked, or the address was blocked), plus 50034 if your user list has names that do not exist. Keep 50053: on the hidden day one spray is answered mostly with it.",
      answer: {
        reference: [REFERENCE],
        mode: "values", keys: ["IPAddress"], fpBudget: 0,
        traps: [
          { ifQuery: "!=\\s*\"0\"", say: "`ResultType != \"0\"` counts every failure, including 50133 (session rejected after a password change) and other interrupts. A phone mast full of reset users is not a spray: count the password-guess codes only." },
          { ifQuery: "^(?![\\s\\S]*50053)", say: "On the hidden day Microsoft starts refusing one spray's address, and most of its attempts come back as 50053. Count 50053 with 50126." },
        ],
      },
      worked: "```\n" + REFERENCE + "\n```\nThe carrier address failed on 12 accounts, but every failure was 50133: the session issued before the reset was rejected and the app asked again. None was a wrong password. Counting only 50126 and 50053 removes it, and keeps the hidden spray that Microsoft answered with 50053 at 12 accounts.",
      debrief: "Tuning here was not a threshold or an allowlist of addresses: it was reading what the noise actually failed with. A reset morning produces session and token errors; a spray produces wrong passwords and lockouts. Counting the right codes made the detection quiet without making it blind.",
    },
  ],
};

export const FORGE_SPRAY_SIGNOFF: MissionTask = {
  type: "mission",
  id: "forge-spray-morning-sx4",
  heading: "Sign It Off",
  mentor: MENTOR,
  dataset: "forge-spray-morning",
  story: "Before the rule is scheduled in Sentinel, Callum wants the note the night shift will read when it fires, and the honest list of what it cannot see.",
  objective: "Write the four-part sign-off note for the spray detection.",
  steps: [
    {
      kind: "report", id: "note", xp: 60,
      prompt: "Write the sign-off note, one slot per part. The checklist reads for facts, not length.",
      slots: [
        {
          id: "logic", label: "What it fires on", maxWords: 60, placeholder: "The codes, the breadth, the success ratio.",
          checks: [
            { label: "the password-guess codes it counts (50126 and 50053)", anyOf: ["50126"] },
            { label: "the breadth threshold: 10 or more accounts from one address", anyOf: ["10 ", "ten ", "re:\\b10\\b"] },
            { label: "the success half: few of those accounts got in from that address", anyOf: ["got in", "success", "signed in", "sign-in", "one in five", "20%", "20 percent"] },
          ],
        },
        {
          id: "ignores", label: "What it ignores on a reset morning, and why", maxWords: 60, placeholder: "Which codes, and what produces them.",
          checks: [
            { label: "names the reset codes it leaves out (50133 or 50173)", anyOf: ["50133", "50173"] },
            { label: "why: they come from the password change itself, not a guess", anyOf: ["reset", "password change", "changed", "revoked", "token"] },
          ],
        },
        {
          id: "blind", label: "What it cannot see", maxWords: 60, placeholder: "A spray this rule would miss.",
          checks: [{ label: "a spray spread over many addresses, each under 10 accounts (or slower than a day)", anyOf: ["many addresses", "many ips", "many ip", "rotat", "distributed", "under 10", "fewer than 10", "below 10", "slower", "across days", "low and slow", "proxies", "proxy"] }],
        },
        {
          id: "follow", label: "Follow-up from the replay, and ATT&CK", maxWords: 40, placeholder: "The account to fix, and the technique.",
          checks: [
            { label: "the account that accepted the replay's password", anyOf: [FORGE_SPRAY_FACTS.weak.split("@")[0]] },
            { label: "T1110.003 (Password Spraying)", anyOf: ["T1110.003"] },
          ],
        },
      ],
      hint: "Four parts: the codes and the two thresholds, the reset codes left out, the spray shape the rule cannot see, the account and the sub-technique.",
      where: "The tuned query holds the codes and the thresholds; the study step found the account; the readings name the spray shapes one source address cannot show.",
      worked: `- **Fires on:** one source address where 10 or more accounts failed with 50126 or 50053 in the day and fewer than one in five of the accounts got in from that address.\n- **Ignores:** 50133 (a session rejected after the reset): a password reset revokes sessions, so every device of a reset user fails with it; it is not a guess. 50173, the revoked refresh token, is in the non-interactive log, which the rule does not read.\n- **Cannot see:** a spray spread over many addresses (a proxy pool), each touching fewer than 10 accounts, or one slower than a day. That needs a per-account view or Entra ID Protection's password spray detection.\n- **Follow-up:** ${FORGE_SPRAY_FACTS.weak.split("@")[0]} accepted the replay's password: reset it, move it off single factor. ATT&CK T1110.003, Password Spraying.`,
      debrief: "A sign-off note that names its own blind spot is the one the next engineer trusts: it says what the rule promises and where the next rule has to start.",
      solution: { slots: {
        logic: "One address where 10 or more accounts failed with 50126 or 50053 and few of them got in from there.",
        ignores: "50133 and 50173, because a password reset revokes sessions and tokens.",
        blind: "A spray rotated across many addresses, each under 10 accounts.",
        follow: `${FORGE_SPRAY_FACTS.weak.split("@")[0]} must be reset. T1110.003`,
      } },
    },
  ],
};

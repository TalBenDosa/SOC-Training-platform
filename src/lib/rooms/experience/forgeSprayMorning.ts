import type { RoomExperience } from "./types";

// "Operation Spray Forge" for the "forge-spray-morning" room: a Detection Forge. NexaCorp (fictional),
// Entra ID sign-ins in Microsoft Sentinel (dataset "forge-spray-morning"); KQL steps graded on the
// visible day and a hidden day within a false-positive budget (src/lib/missions/rooms/forgeSprayMorning.ts).
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (forge brief), r2 (sprays and resets) | r3 (KQL for the shape), q1, mt1, o1 |
// sx1 (read the replay) | sx2 (write: the use case) | sx3 (tune: budget zero) | sx4 (sign-off: boss).
// The missions ARE the practice (mission rooms are exempt from the game mix, labIntegrity.test.ts);
// the two readings that teach a skill each get one field lab over another tenant's evidence.
// Signature mechanic: the hidden second day, which every query must also pass. No films.
// Scene: its own card hall config (facilityforgespraymorning).

export const FORGE_SPRAY_MORNING: RoomExperience = {
  roomId: "forge-spray-morning",
  codename: "Operation Spray Forge",
  theme: "identity",
  handler: { name: "Callum Reyes", role: "Detection Engineering Lead, NexaCorp" },
  briefing: [
    "NexaCorp. The password spray rule was switched off in October: forty pages before nine on every reset morning.",
    "On Tuesday the purple team replayed a spray against 27 accounts, with approval.",
    "The same morning the helpdesk reset 64 passwords. Offices, phones and the VPN failed all morning.",
    "Callum Reyes wants the detection rebuilt on this day, and proved on a second day you will never see.",
  ],
  mission: "In the Sentinel workspace: read the replay and the reset noise, turn the use case into a KQL detection within a budget of one false positive, tune it to zero on both days, then sign it off.",
  estimate: "~75 min",
  look: { primary: "#fdba74", secondary: "#38bdf8", warn: "#fb7185" },
  scene: "facilityforgespraymorning",
  layout: "facility",
  stations: [
    {
      id: "brief",
      label: "Forge Brief and Two Shapes",
      topic: "The recorded day, the noise, the hidden day · spray, brute force, stuffing · SigninLogs and the non-interactive log · 50126, 50053, 50133, 50173 · smart lockout",
      tagline: "Guessing, or recovering?",
      building: "reception",
      taskIds: ["forge-spray-morning-r1", "forge-spray-morning-r2"],
    },
    {
      id: "kql",
      label: "KQL for the Shape",
      topic: "summarize by source · dcountif · use case to where-clauses · thresholds from the noise · scheduling · the blind spot",
      tagline: "Breadth, then success, then codes",
      building: "lab",
      taskIds: ["forge-spray-morning-r3", "forge-spray-morning-q1", "forge-spray-morning-mt1", "forge-spray-morning-o1"],
    },
    {
      id: "replay",
      label: "Read the Replay",
      topic: "The replay's width and codes · the account that got in · the resets in AuditLogs · 50173",
      tagline: "Study before you write",
      building: "archive",
      taskIds: ["forge-spray-morning-sx1"],
    },
    {
      id: "usecase",
      label: "The Use Case",
      topic: "10 or more accounts from one source · few got in · budget: one address",
      tagline: "Write it as the team defined it",
      building: "factory",
      taskIds: ["forge-spray-morning-sx2"],
    },
    {
      id: "zero",
      label: "Budget Zero",
      topic: "The carrier address · guess codes against reset codes · the hidden spray answered with 50053",
      tagline: "No pages for a phone mast",
      building: "control",
      taskIds: ["forge-spray-morning-sx3"],
    },
    {
      id: "signoff",
      label: "Sign It Off",
      topic: "What it fires on · what it ignores · what it cannot see · the weak account · T1110.003",
      tagline: "Name the blind spot",
      building: "ticket",
      taskIds: ["forge-spray-morning-sx4"],
      boss: true,
    },
  ],
  briefings: {
    "forge-spray-morning-r2": [
      {
        kind: "worksheet",
        title: "Five Sources on a Reset Morning",
        hints: [
          "For each source read three things: how many accounts it tried, which result codes its failures carry, and how many successes it had.",
          "Breadth alone is not enough: check the codes before calling a source a spray, and compare successes with failures to spot the office.",
        ],
        teaches: "Telling password sprays from a reset morning's noise by breadth, failure codes and successes per source. It practices the reading on sprays and resets in the sign-in logs. Analysts make exactly these calls on the morning after a password reset, when every rule is noisy.",
        primer: {
          title: "Breadth, Codes, Successes",
          points: [
            "A spray tries many accounts from one source and mostly fails with wrong-password codes.",
            "Users recovering from a reset fail too, but with reset-related codes and many successes.",
            "A spray source with a success is the urgent one: that account is in the attacker's hands.",
          ],
        },
        prompt: "contoso-labs.example (not the case) reset 30 passwords this morning. Its analyst summarized the day's interactive sign-ins per source address. Decide what each source is.",
        caption: "SigninLogs summarized by IPAddress · contoso-labs.example · one day",
        columns: ["IPAddress", "Accounts failed with 50126 or 50053", "Accounts failed with 50133 only", "Accounts that got in", "Notes"],
        rows: [
          ["203.0.113.90", "0", "14", "1", "mobile carrier address"],
          ["198.51.100.61", "19", "0", "1", "hosting provider, one attempt per account"],
          ["203.0.113.5", "33", "41", "118", "head office egress"],
          ["198.51.100.140", "2", "0", "2", "a home broadband address"],
          ["192.0.2.44", "11", "0", "0", "two attempts per account, 30 minutes apart"],
        ],
        questions: [
          { id: "count", q: "How many of the five sources are password sprays?", hint: "Breadth with guess codes, and few or no successes.", answer: ["2", "two"], why: "198.51.100.61 (19 accounts, one success) and 192.0.2.44 (11 accounts, two passwords each). The office is wide but its accounts get in; the carrier is wide but has no guesses; the home address is narrow." },
          { id: "phones", q: "Which address looks like a spray by breadth and success, but is not one?", hint: "Look at the codes its failures carry.", answer: ["203.0.113.90"], why: "Fourteen accounts, one success, but every failure is 50133: sessions rejected after the resets, on phones behind one carrier address." },
          { id: "found", q: "Which spray found a working password?", hint: "A spray row with a success.", answer: ["198.51.100.61"], why: "One account got in from the spray's own address: the first thing to act on. A rule that demands zero successes would have dropped exactly this source." },
          { id: "office", q: "Which address is the office recovering from the resets?", hint: "Many failures, and even more successes.", answer: ["203.0.113.5"], why: "33 accounts guessed wrong and 118 got in from the same egress: people typing an old password, then the new one." },
        ],
      },
    ],
    "forge-spray-morning-r3": [
      {
        kind: "reader",
        title: "Review a Draft Before It Ships",
        hints: [
          "Read each line and ask what rows it keeps or removes, using the reading's spray shape.",
          "Look at the result-code filter, at whether the count is attempts or distinct accounts, and at what the join throws away.",
        ],
        teaches: "Reviewing a KQL spray rule line by line for the lines that would page on noise or hide the attack. It practices the reading on KQL for the spray shape: which result codes to keep, breadth over volume, and what an anti-join removes. Detection engineers do this review before a sign-in rule goes live.",
        primer: {
          title: "Three Ways a Spray Rule Goes Wrong",
          points: [
            "Keeping every non-zero result code pulls in reset and MFA noise, not just wrong passwords.",
            "Counting attempts measures volume; a spray is about how many different accounts were tried.",
            "A leftanti join removes every address that had any success, including the spray that worked.",
          ],
        },
        prompt: "A colleague at contoso-labs.example (not the case) wants to schedule this spray detection tonight. Read it line by line and find what will go wrong on a reset morning or against a real spray.",
        source: "Sentinel analytics rule draft · 'Password spray from one source' · KQL",
        lines: [
          "SigninLogs",
          "| where TimeGenerated > ago(1d)",
          "| where ResultType != \"0\"",
          "| summarize Accounts = dcount(UserPrincipalName), Attempts = count() by IPAddress",
          "| where Attempts >= 25",
          "| join kind=leftanti (SigninLogs | where TimeGenerated > ago(1d) and ResultType == \"0\" | distinct IPAddress) on IPAddress",
          "| project IPAddress, Accounts, Attempts",
        ],
        notes: {
          0: "The interactive sign-ins: the right table for a ROPC spray.",
          1: "One day of lookback: right for a slow spray.",
          3: "dcount gives breadth, count gives volume: only one of them describes a spray.",
          6: "The output: one row per flagged address.",
        },
        objectives: [
          { id: "codes", type: "line", task: "Tap the line that will page on a phone mast full of reset users.", hint: "Which failures does it keep?", answer: [2], why: "ResultType != \"0\" keeps 50133 and 50173, which a reset produces on every device. A spray detection counts the guess codes: 50126 and 50053." },
          { id: "volume", type: "line", task: "Tap the line that measures volume where the use case asks for breadth.", hint: "Attempts or accounts?", answer: [4], why: "A single phone retrying fifty times passes Attempts >= 25, and a spray of 12 accounts with one try each does not. Filter on the distinct accounts." },
          { id: "success", type: "line", task: "Tap the line that hides the spray that matters most.", hint: "What does leftanti remove?", answer: [5], why: "The anti-join drops every address with any success, so a spray that guessed one password right disappears. Compare successes with failures instead of demanding none." },
        ],
        lesson: "Review a spray query clause by clause: which codes count as a guess, whether it measures accounts or attempts, and whether a single success can hide the spray. Each mistake has a reset-morning or real-spray consequence.",
        fieldNote: "Before you schedule a detection, run it over the last month a day at a time and list the addresses it would have paged on. Every one you cannot explain is a question for the use case, not a reason to raise the threshold.",
      },
    ],
  },
};

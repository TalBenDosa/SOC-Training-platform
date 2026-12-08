/**
 * analyst-mindset: the room's practical missions.
 *
 *  - mind-mx2 "Does the Calendar Cover It?": before the encoded-PowerShell verdict the learner
 *    finds the change calendar entry that fits this host group and minute (near misses).
 *  - mind-mx1 (SIGNATURE) "Fix the Note Before It Closes": a colleague's draft ticket note on a
 *    sign-in alert; the learner labels each line fact or assumption, finds the fact that breaks
 *    the conclusion and rewrites the note: facts, open checks, decision.
 */
import type { MissionTask } from "../types";

const MENTOR = "Lena Sorensen";
const KIND = ["Fact: in the data", "Assumption: not verified"];

export const MIND_MX2: MissionTask = {
  type: "mission",
  id: "mind-mx2",
  heading: "Does the Calendar Cover It?",
  mentor: MENTOR,
  story: "22:49 UTC, 5 September. The HIGH alert on WS-HR-1188 is open: powershell.exe with an -enc command at 22:47:12, parent Veeam.EndPoint.Service.exe, running as SYSTEM. Lena: \"Before you decide anything, open the change calendar. Does an entry cover this host, this tool and this minute? Name it, or tell me none does.\"",
  objective: "Name the change calendar entry that covers the 22:47 activity on WS-HR-1188, or none.",
  artifacts: [
    {
      id: "hosts",
      title: "Asset groups (extract)",
      format: "mono",
      body: "HR-WKS: WS-HR-1101 to WS-HR-1199\nFIN-WKS: WS-FN-2001 to WS-FN-2099\nIT-WKS: WS-IT-0901 to WS-IT-0999",
    },
    {
      id: "cal",
      title: "IT change calendar, recurring entries (times UTC)",
      format: "mono",
      body: [
        "Change     | Description                                  | Group   | Tool            | Schedule",
        "CHG0012840 | Nightly endpoint backup                      | FIN-WKS | Veeam Agent     | daily 22:45",
        "CHG0012855 | Nightly endpoint backup                      | HR-WKS  | Veeam Agent     | daily 22:45",
        "CHG0012861 | Monthly patching                             | HR-WKS  | Config Manager  | 2nd Tuesday 22:00",
        "CHG0012877 | Weekly full backup                           | HR-WKS  | Veeam Agent     | Sundays 01:00",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the asset group of WS-HR-1188.\n2. Find the entry whose group, tool and schedule fit a Veeam-launched command at 22:47 on a Thursday.\n3. Enter its change number, or none.",
      artifactIds: ["hosts", "cal"],
      fields: [
        {
          id: "chg", label: "Covering change (number, or none)", format: "text",
          accept: ["CHG0012855"],
          coach: "Group, tool and time must all fit, not just one of them.",
          traps: [
            { value: "CHG0012840", say: "Same job and time, but for the finance group. WS-HR-1188 is in HR-WKS." },
            { value: "CHG0012861", say: "Right group, but patching runs through Configuration Manager on the second Tuesday, not through Veeam on a Thursday." },
            { value: "CHG0012877", say: "That backup runs on Sundays at 01:00." },
            { value: "none", say: "One entry fits the group, the tool and the time." },
          ],
        },
      ],
      hint: "Find the host's group first. Then read every column of each entry, not just the description.",
      where: "Asset groups for the host; the calendar's Group, Tool and Schedule.",
      worked: "WS-HR-1188 is in HR-WKS. CHG0012855 is the nightly Veeam backup for HR-WKS at 22:45, two minutes before the command. The finance entry has the same text for another group; patching uses another tool on another day; the weekly backup runs Sundays.",
      debrief: "\"There is a backup at 22:45\" is not the same as \"the backup for this host's group, by this tool, at this time\". The second sentence is the one you cite.",
    },
  ],
};

export const MIND_MX1: MissionTask = {
  type: "mission",
  id: "mind-mx1",
  heading: "Fix the Note Before It Closes",
  mentor: MENTOR,
  story: "End of shift. A colleague drafted the note below on an Entra ID alert for j.alvarez and wants to close it before handover. The only data checked so far is her own sign-in log. Lena reads it and sends it back to you: \"Half of this note is guesswork written as fact. Sort it, find the line that breaks the conclusion, and rewrite it.\"",
  objective: "Label each line of the draft fact or assumption, find the fact that breaks its conclusion, and rewrite the note.",
  artifacts: [
    {
      id: "signin",
      title: "Entra ID sign-in log, j.alvarez@halcyon-ins.example (extract; UTC)",
      format: "mono",
      body: [
        "Time      Result                       IP             Location        AuthenticationRequirement  Detail",
        "02:09:31  Failure (50074)              203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA push sent",
        "02:10:02  Failure (500121)             203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA denied by user",
        "02:11:15  Failure (500121)             203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA denied by user",
        "02:12:40  Failure (500121)             203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA push timed out",
        "02:13:22  Failure (500121)             203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA push timed out",
        "02:14:05  Success                      203.0.113.77   Lisbon, PT      multiFactorAuthentication  MFA approved (push)",
        "",
        "Previous 90 days: all sign-ins from 10.20.0.0/16 and the office VPN pool, New York.",
      ].join("\n"),
    },
    {
      id: "draft",
      title: "Draft ticket note (colleague)",
      format: "text",
      body: [
        "1. j.alvarez signed in successfully from Lisbon at 02:14 UTC.",
        "2. MFA was approved, so it was her.",
        "3. She is probably travelling for the Lisbon conference.",
        "4. Before the success there were five failed MFA attempts in five minutes from the same IP.",
        "5. No other accounts are affected.",
        "Conclusion: legitimate travel, close as benign.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "sort", xp: 30,
      prompt: "1. Label each draft line: is it in the data, or is it inferred or taken on trust?\n2. Pick the line whose fact breaks the conclusion.\n3. Pick what the case should be now.",
      artifactIds: ["signin", "draft"],
      fields: [
        { id: "l2", label: "Line 2: MFA was approved, so it was her", format: "choice", options: KIND, accept: ["Assumption: not verified"], coach: "The approval is in the log. Who pressed it is not." , traps: [{ value: "Fact: in the data", say: "The log shows a push was approved. That the person approving was her, awake and meaning to, is the inference: MFA fatigue looks exactly like this." }] },
        { id: "l3", label: "Line 3: She is probably travelling for the conference", format: "choice", options: KIND, accept: ["Assumption: not verified"], coach: "Where in the data is travel?" },
        { id: "l4", label: "Line 4: Five failed MFA attempts in five minutes before the success", format: "choice", options: KIND, accept: ["Fact: in the data"], coach: "Count the failures in the log." },
        { id: "l5", label: "Line 5: No other accounts are affected", format: "choice", options: KIND, accept: ["Assumption: not verified"], coach: "What was checked so far?", traps: [{ value: "Fact: in the data", say: "Only her own sign-in log was checked. Nobody has looked at other accounts from 203.0.113.77." }] },
        { id: "breaks", label: "The line whose fact breaks the conclusion", format: "choice", options: ["Line 1", "Line 2", "Line 3", "Line 4", "Line 5"], accept: ["Line 4"], coach: "Which fact does not fit a traveler signing in once?" },
        { id: "now", label: "What the case should be now", format: "choice", options: ["Close as benign", "Close as false positive", "Keep open: suspected MFA fatigue, escalate"], accept: ["Keep open: suspected MFA fatigue, escalate"], coach: "If you are wrong about closing, what does it cost?" },
      ],
      hint: "For each line ask: could another analyst confirm it by looking at the same data? If not, it is an assumption, however likely it sounds.",
      where: "The sign-in log for what is in the data; the story for what was checked.",
      worked: "Line 1 and line 4 are in the log. Line 2 turns an approved push into a person, line 3 invents a reason, and line 5 claims a check nobody ran. Line 4 breaks the conclusion: five denied or ignored pushes in five minutes, then an approval, from a country she has never signed in from, is the MFA fatigue pattern. The case stays open and goes up.",
      debrief: "The draft was not lying. Every line sounded reasonable, and the one fact that mattered was written in the middle of the note as if it supported closing. Labeling each line is what made it stand out.",
    },
    {
      kind: "report", id: "note", xp: 35,
      prompt: "Rewrite the ticket note in three parts: what the log shows, what is still open and how you will check it, and the decision.",
      slots: [
        {
          id: "facts", label: "What the log shows", maxWords: 60, placeholder: "The log shows ...",
          checks: [
            { label: "The source IP", anyOf: ["203.0.113.77"] },
            { label: "The failed or denied pushes", anyOf: ["five", "5 ", "denied", "failed"] },
            { label: "The approval at 02:14", anyOf: ["02:14"] },
            { label: "New for this user", anyOf: ["never", "first", "new", "90 days"] },
          ],
          forbidden: [{ pattern: "re:\\bso it was her\\b", say: "That is the assumption the rewrite removes." }],
        },
        {
          id: "open", label: "Still open, and how to check", maxWords: 60, placeholder: "Unverified: ... Check: ...",
          checks: [
            { label: "Verify with the user on a known channel", anyOf: ["phone", "call", "known number", "manager", "out of band", "out-of-band"] },
            { label: "Check other accounts from the same IP", anyOf: ["other accounts", "other users", "same IP"] },
          ],
        },
        {
          id: "decision", label: "Decision", maxWords: 40, placeholder: "Escalate ..., revoke ...",
          checks: [
            { label: "Escalates", anyOf: ["escalat"] },
            { label: "A containing action on the session", anyOf: ["revoke", "reset", "sign out", "disable"] },
          ],
          forbidden: [{ pattern: "re:\\bclose[ds]? as benign\\b", say: "Not with five unexplained pushes before the approval." }],
        },
      ],
      solution: {
        slots: {
          facts: "The log shows five failed MFA pushes (denied or timed out) from 203.0.113.77 in Lisbon between 02:09 and 02:13, then an approved push at 02:14. In 90 days she has never signed in from outside New York.",
          open: "Unverified: who approved the push, and whether she is travelling. Check: call her on the number in the HR record, and search sign-ins from the same IP for other accounts.",
          decision: "Suspected MFA fatigue. Escalate to Tier 2 and revoke her sessions until she confirms.",
        },
      },
      hint: "Use \"the log shows\" for facts and \"unverified\" for everything else. Every open item gets a way to check it.",
      where: "Your labels, the sign-in log and the last reading on facts, assumptions and when to stop.",
      worked: "Facts: five failed pushes from 203.0.113.77 (Lisbon) 02:09 to 02:13, approval at 02:14, never seen outside New York in 90 days.\nOpen: who approved and whether she travels; call her on a known number, check other accounts from the same IP.\nDecision: suspected MFA fatigue, escalate, revoke sessions.",
      debrief: "Another analyst can now reproduce every fact from the log, see what is not yet known and why the case is not closed. That is the test the last reading sets before any close.",
    },
  ],
};

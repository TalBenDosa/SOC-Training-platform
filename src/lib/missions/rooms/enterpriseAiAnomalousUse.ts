/**
 * enterprise-ai-anomalous-use, wave 2 signature: tune AI-VOL-02 on the whole peer group's data.
 * The learner measures the current rule on a closing day (every paralegal up), measures the peer
 * condition, checks that the tuned rule still catches the one account that rose alone, and writes
 * the tuning note. Applies aianu-r1 (Normal First: Baselines and Peers).
 */
import type { MissionTask } from "../types";

const TABLE = [
  "Claude Enterprise activity, Corporate paralegals, records per account and day (from the Activity Feed table)",
  "median = the account's median claude_chat_created per working day over the last 30 working days",
  "",
  "account                          median  Thu 19 Nov created  Thu 19 Nov viewed  Fri 20 Nov created  Fri 20 Nov viewed",
  "a.brook@calderrowe.example         10            42                 300                 11                 120",
  "c.dunmore@calderrowe.example       12            40                 280                 13                 160",
  "d.osei@calderrowe.example           8            30                 210                 49                 230",
  "e.farrow@calderrowe.example        14            58                 340                 15                 140",
  "g.hale@calderrowe.example           9            38                 190                  8                 610",
  "j.hartwell@calderrowe.example      12            41                 260                 12                 130",
  "k.ives@calderrowe.example          11            46                 310                 10                  95",
  "l.marsh@calderrowe.example         10            34                 220                  9                 110",
  "n.pryce@calderrowe.example         13            39                 240                 14                 150",
  "o.quinn@calderrowe.example          9            25                 180                 10                 100",
  "r.sato@calderrowe.example          11            47                 290                 11                 120",
].join("\n");

const RULES = [
  "AI-VOL-02 today:   for each account, ratio = created today / the account's median. Alert when ratio >= 4.",
  "AI-VOL-02 tuned:   alert when the account's ratio >= 4 AND the peer group's median ratio (the median of the eleven ratios) is below 2.",
  "",
  "Thursday 19 November was the closing for the data room review; every Corporate paralegal worked on it.",
].join("\n");

export const AIANU_TUNE: MissionTask = {
  type: "mission",
  id: "aianu-mx1",
  heading: "Tune AI-VOL-02 on the Whole Group",
  mentor: "Ruth Calloway, Detection Engineer, Calder & Rowe",
  story: "Thursday's closing buried the on-call analyst in AI-VOL-02 alerts, all from the same busy team. Ruth has drafted a peer condition and wants it proved on the two days before it goes live: quiet on a day the whole group works hard, still loud on a day one account rises alone.",
  objective: "Measure the current and the tuned rule on two days of the peer group's data, then write the tuning note.",
  artifacts: [
    { id: "table", title: "Peer group counts, Thursday and Friday", format: "mono", body: TABLE },
    { id: "rules", title: "The rule today, and Ruth's draft", format: "text", body: RULES },
  ],
  steps: [
    {
      kind: "fields",
      id: "measure",
      xp: 35,
      prompt: "1. For Thursday, work out each account's ratio from claude_chat_created and count the alerts the rule raises today.\n2. Work out Thursday's peer median ratio (the middle of the eleven ratios).\n3. Apply the tuned rule to Friday and name the account it alerts on.",
      artifactIds: ["table", "rules"],
      fields: [
        {
          id: "thu", label: "Alerts the current rule raises on Thursday", format: "int", accept: ["5"],
          coach: "Divide each account's Thursday created count by its own median, and count the ratios of 4 or more.",
          traps: [{ value: "11", say: "That counts every account that rose. The rule alerts at a ratio of 4 or more, not at any rise." }],
        },
        {
          id: "peer", label: "Thursday's peer median ratio (one or two decimals)", format: "number", accept: ["3.75"], tolerance: 0.06,
          coach: "Sort the eleven Thursday ratios and take the sixth, the middle one.",
        },
        {
          id: "fri", label: "The account the tuned rule alerts on, on Friday", format: "account",
          accept: ["d.osei@calderrowe.example"],
          coach: "On Friday the peer median ratio is back near 1, so the tuned rule behaves like the old one: look for a created ratio of 4 or more.",
          traps: [
            { value: "g.hale@calderrowe.example", say: "Her 610 records are claude_chat_viewed, app loads. Her chats created fell to 8, below her median." },
          ],
        },
      ],
      hint: "Ratios from chats created only, each against the account's own median. Then the middle of the eleven.",
      where: "The median and created columns; leave the viewed columns out of every ratio.",
      worked: "Thursday ratios: a.brook 4.2, c.dunmore 3.33, d.osei 3.75, e.farrow 4.14, g.hale 4.22, j.hartwell 3.42, k.ives 4.18, l.marsh 3.4, n.pryce 3.0, o.quinn 2.78, r.sato 4.27. **5** are 4 or more. Sorted, the sixth is **3.75**, so the tuned rule is silent on Thursday. Friday's peer median ratio is about 1.07 and only **d.osei** (49 / 8 = 6.1) reaches 4; g.hale's 610 are views.",
      debrief: "A peer condition separates \"the team is busy\" from \"one account is different\": on the closing day every ratio rose, so none of them was news; on Friday one account rose alone. Proving a tuning on a noisy day and on a day that must still alert is what turns a threshold change into a justified one.",
    },
    {
      kind: "report",
      id: "note",
      xp: 30,
      prompt: "Write the tuning note for the rule's change record. One slot per part.",
      slots: [
        {
          id: "change", label: "The change", maxWords: 40, placeholder: "What the rule now requires",
          checks: [
            { label: "Adds the peer condition", anyOf: ["peer"] },
            { label: "Uses the median ratio of the group", anyOf: ["median"] },
            { label: "Keeps counting chats created, not views", anyOf: ["created"] },
          ],
        },
        {
          id: "evidence", label: "The evidence", maxWords: 50, placeholder: "Thursday and Friday, before and after",
          checks: [
            { label: "Thursday's alerts drop from five to none", anyOf: ["re:\\b(5|five)\\b"] },
            { label: "Friday's single riser still alerts", anyOf: ["d.osei", "osei"] },
          ],
        },
        {
          id: "risk", label: "What the tuned rule can miss, and the cover", maxWords: 50, placeholder: "The blind spot, and what still watches it",
          checks: [
            { label: "Names the blind spot: misuse on a day the whole group is busy", anyOf: ["deadline", "closing", "whole group", "busy", "everyone", "group-wide", "group wide"] },
            { label: "Names what still covers it (exports, keys, sign-in context or another rule)", anyOf: ["export", "key", "sign-in", "sign in", "location", "another rule", "other rule", "upload"] },
          ],
        },
      ],
      solution: {
        slots: {
          change: "AI-VOL-02 still counts claude_chat_created per account against the account's own median, and now alerts only when the ratio is 4 or more and the peer group's median ratio is below 2.",
          evidence: "Thursday's closing: 5 alerts today, none with the peer condition (peer median ratio 3.75). Friday: the tuned rule still alerts on d.osei at 6.1.",
          risk: "It can miss misuse hidden inside a closing or deadline day when the whole group is busy. The export and API key rules and the sign-in context checks still cover that day.",
        },
      },
      hint: "What changed, what the two days show, and the day the new condition would hide something.",
      where: "Your step 1 numbers and the reading's rule on peers rising together.",
      worked: "Change: chats created per account against its own median, alert at ratio 4 or more only when the peer median ratio is below 2.\nEvidence: Thursday 5 alerts to none (peer median ratio 3.75); Friday d.osei still alerts at 6.1.\nRisk: misuse on a group-wide deadline day is hidden; exports, key events and sign-in context still alert.",
      debrief: "Every tuning trades noise for a blind spot, and the change record should say which. Naming the cover (rules that do not depend on volume) is what lets a reviewer accept the trade instead of guessing at it.",
    },
  ],
};

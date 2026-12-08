/**
 * ai-data-leakage-analysis, wave 2 signature: fill the leak scoping worksheet for a second case and
 * report it to the privacy officer. The learner keeps only completed actions to the one destination,
 * deduplicates the subject ranges from the evidence copies, settles the account type, and writes the
 * measured answer with its confidence and its limits. Applies ailk-r3 (The Scoping Worksheet).
 */
import type { MissionTask } from "../types";

const ROWS = [
  "Purview Activity explorer export · user a.pereira@tessaly.example · device TSY-LT-0442 · 2026-11-19 (UTC)",
  "Sensitive information type on every row: Tessaly Trial Subject ID (pattern TX311-nnnn)",
  "",
  "#  time   Activity             TargetDomain                  EnforcementMode  Justification                                       UniqueCount  evidence copy: subject IDs",
  "1  18:05  PastedToBrowser      gemini.google.com             2 (warn)         This is part of an established business workflow    60           TX311-0001 to TX311-0060",
  "2  18:09  PastedToBrowser      gemini.google.com             2 (warn)         (empty: user canceled at the warning)               25           TX311-0061 to TX311-0085",
  "3  18:20  FileUploadedToCloud  gemini.google.com             2 (warn)         This is part of an established business workflow    120          TX311-0041 to TX311-0160",
  "4  18:31  PastedToBrowser      Microsoft 365 Copilot          5 (allow)        (none needed: sanctioned)                           30           TX311-0101 to TX311-0130",
  "5  18:44  FileUploadedToCloud  gemini.google.com             4 (block)        (none: blocked)                                     50           TX311-0161 to TX311-0210",
  "6  18:52  PastedToBrowser      gemini.google.com             2 (warn)         This is part of an established business workflow    15           TX311-0150 to TX311-0164",
].join("\n");

const CONTEXT = [
  "Case notes",
  "- Tessaly has no agreement with Google for Gemini and no Google Workspace tenant. Microsoft 365 Copilot is the sanctioned assistant.",
  "- Zscaler rows for gemini.google.com, 18:00 to 19:00: HTTPS, ssldecrypted yes; the browser session is signed in to a Google account ending @gmail.example.",
  "- 19:02: a.pereira, on the phone with the analyst, confirms she used her personal Google account to reformat the subject list, and deletes the two Gemini conversations while on the call.",
  "- 19:05: the analyst records the time of awareness in the case and calls the incident lead.",
].join("\n");

export const AILK_WORKSHEET: MissionTask = {
  type: "mission",
  id: "ailk-mx1",
  heading: "Fill the Worksheet for the Privacy Officer",
  mentor: "Lena Okonjo, Incident Lead, Tessaly Pharma",
  story: "Thursday evening, a second case: a data manager on trial TX-311 and an AI site Tessaly has no agreement with. Lena has the export and your case notes in front of her. \"The privacy officer needs numbers she can defend,\" she says. \"Completed actions only, every person counted once, and say what we cannot know.\"",
  objective: "Fill the scoping worksheet from the export, then write the measured answer to the privacy officer.",
  artifacts: [
    { id: "rows", title: "Activity explorer export with evidence copies", format: "mono", body: ROWS },
    { id: "notes", title: "Case notes", format: "text", body: CONTEXT },
  ],
  steps: [
    {
      kind: "fields",
      id: "worksheet",
      xp: 35,
      prompt: "1. Keep only the rows to the outside AI site whose action completed (read EnforcementMode and Justification).\n2. Count those transfers.\n3. From the evidence copies, count each subject once across those rows.\n4. Settle the destination and the account type from the case notes.",
      artifactIds: ["rows", "notes"],
      fields: [
        {
          id: "transfers", label: "Completed transfers to the outside AI site", format: "int", accept: ["3"],
          coach: "A canceled warning and a block did not complete. The sanctioned assistant is not the outside site.",
          traps: [
            { value: "4", say: "One of the four rows to that site was canceled at the warning: the Justification is empty." },
            { value: "5", say: "Row 5 is mode 4, block: it stopped on the device." },
          ],
        },
        {
          id: "unique", label: "Unique trial subjects whose IDs reached it", format: "int", accept: ["164"],
          coach: "Join the ranges of the completed rows and count the IDs in the result. Overlaps count once.",
          traps: [
            { value: "195", say: "That adds the UniqueCounts of the three rows. Rows 3 and 1 overlap (0041 to 0060), and row 6 overlaps row 3." },
            { value: "160", say: "Row 6 adds four subjects beyond row 3's range: 0161 to 0164." },
          ],
        },
        {
          id: "dest", label: "Destination host", format: "domain", accept: ["gemini.google.com"],
          coach: "TargetDomain of the completed rows.",
        },
        {
          id: "account", label: "Account type at the destination", format: "choice",
          options: ["Company account under an agreement", "Personal account outside Tessaly's control"],
          accept: ["Personal account outside Tessaly's control"],
          coach: "Start with the contract fact, then the session and the user's own account.",
        },
      ],
      hint: "Completed means warned and continued with a Justification. Then join the ID ranges; do not add the counts.",
      where: "EnforcementMode, Justification and TargetDomain on each row, the evidence copy column, and the first three case notes.",
      worked: "Completed to **gemini.google.com**: rows 1, 3 and 6 (**3** transfers). Row 2 was canceled, row 5 blocked, row 4 is Copilot. Ranges 0001 to 0060, 0041 to 0160 and 0150 to 0164 join to 0001 to 0164: **164** subjects. No agreement with Google, no Workspace tenant, a personal account in the session and the user's own statement: **personal account outside Tessaly's control**.",
      debrief: "The worksheet's numbers come from completed rows and the evidence copies, not from adding counts: the naive sum here overstates the people affected by 31. The account type rests on a contract fact first, then on the session, then on what the user says, in that order of strength.",
    },
    {
      kind: "report",
      id: "privacy",
      xp: 30,
      prompt: "Write the case summary for the privacy officer. Facts only; she decides severity and notification.",
      slots: [
        {
          id: "facts", label: "What left, where, how much", maxWords: 60, placeholder: "Data type, destination and account, transfers, unique subjects",
          checks: [
            { label: "Names the data (trial subject IDs)", anyOf: ["subject"] },
            { label: "Gives the unique count", anyOf: ["164"] },
            { label: "Names the destination and that the account is personal", anyOf: ["personal"] },
          ],
          forbidden: [
            { pattern: "re:\\ball (the |of the )?(subjects|records|trial)", say: "Only the subjects in the completed rows left; the blocked and canceled rows did not." },
            { pattern: "re:\\bno data (left|was sent)", say: "Three transfers completed." },
          ],
        },
        {
          id: "confidence", label: "How sure, and what we cannot know", maxWords: 60, placeholder: "Where each number comes from, and the limits",
          checks: [
            { label: "Says the count comes from the evidence copies or the export", anyOf: ["evidence cop", "export", "activity explorer"] },
            { label: "Says the deletion cannot be verified", anyOf: ["cannot verify", "can't verify", "not verifiable", "unverifiable", "cannot be verified", "not be verified"] },
            { label: "Says the data cannot be rotated", anyOf: ["rotate", "rotation", "cannot be recalled", "cannot be taken back"] },
          ],
        },
        {
          id: "clock", label: "Time of awareness and inputs handed over", maxWords: 40, placeholder: "When Tessaly became aware, and what you are handing over",
          checks: [
            { label: "Gives the recorded time of awareness", anyOf: ["19:0", "awareness", "aware"] },
            { label: "Leaves the notification decision to the privacy function", anyOf: ["your decision", "privacy", "notification", "decide", "article 33", "72"] },
          ],
        },
      ],
      solution: {
        slots: {
          facts: "Tessaly Trial Subject IDs for 164 unique TX-311 subjects reached gemini.google.com in 3 completed transfers on 19 November (18:05, 18:20, 18:52 UTC), on a personal Google account outside Tessaly's control.",
          confidence: "The count comes from the Activity explorer export and its evidence copies, completed rows only. The user deleted the conversations at 19:02, but we cannot verify that on a personal account, and subject IDs cannot be rotated.",
          clock: "Time of awareness recorded at 19:02 UTC. The notification decision under Article 33 is the privacy function's; the export is preserved in the case.",
        },
      },
      hint: "Three parts: the measured facts, the confidence and limits, and the clock.",
      where: "Your worksheet answers, the case notes, and the reading's sections on recall and notification inputs.",
      worked: "Facts: 164 unique TX-311 subject IDs, 3 completed transfers to gemini.google.com, personal account.\nConfidence: from the export and evidence copies, completed rows only; deletion by the user is not verifiable; IDs cannot be rotated.\nClock: aware at 19:02 UTC; notification is the privacy function's decision.",
      debrief: "A privacy officer needs numbers she can defend and a plain statement of what is unknown. Saying \"deleted, not verifiable, cannot be rotated\" is what keeps the case honest: it neither inflates the leak nor declares it recalled.",
    },
  ],
};

/**
 * Room "false-positive-validation" (Galloway Print): the signature deliverable.
 *
 *   irfp-mx1  write the closure note for alert 2 (README.txt burst on GPW-FS02): classification
 *             and reason, evidence a reviewer can re-check, and the tuning request  (report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Imogen Varga, SOC Analyst, Galloway Print";

export const IRFP_CLOSURE: MissionTask = {
  type: "mission",
  id: "irfp-mx1",
  heading: "Write the Closure Note for Alert 2",
  mentor: MENTOR,
  story: "Alert 2 is decided. Before Imogen closes it in Sentinel, she writes the closing comment. Galloway's reviewers re-open a sample of closed alerts every month and check each note against the records it cites, without asking the analyst.",
  objective: "Write the closure note for alert 2 so a reviewer can re-check every claim, and ask detection engineering for the right fix.",
  artifacts: [
    {
      id: "a2", title: "Alert 2 summary", format: "mono",
      body: [
        "Rule        Possible ransom note written (Sysmon 11, >20 files named *README*.txt or *DECRYPT*.txt by one process in 10 minutes)",
        "Host        GPW-FS02.gallowayprint.example",
        "Time        2026-11-21 21:47 UTC",
        "Process     C:\\Windows\\System32\\Robocopy.exe, User GALLOWAY\\adm-tlund",
        "Matches     64 files named README.txt in 6 minutes under E:\\Jobs\\Clients\\",
      ].join("\n"),
    },
    {
      id: "review", title: "What Imogen checked", format: "text",
      body: "Folder listing of \\\\GPW-FS01\\D$\\Jobs: all 64 README.txt files exist there, same folders, prepress instructions per client. No file name on GPW-FS02 contains DECRYPT. Defender shows no renames or deletions on either server. CHG0047316 (migrate GPW-FS01 to GPW-FS02, robocopy /MIR /COPYALL by adm-tlund) had work running from 18:12:40 to 01:34:05.",
    },
  ],
  steps: [
    {
      kind: "report", id: "note", xp: 45,
      prompt: "Write the closing comment in three parts. Cite records by name or number; no claim without a source.",
      slots: [
        {
          id: "class", label: "Classification and reason", maxWords: 40, placeholder: "Classification, then why in one sentence",
          checks: [
            { label: "False positive", anyOf: ["false positive"] },
            { label: "Incorrect alert logic: the rule decides on the file name alone", anyOf: ["incorrect alert logic", "alert logic", "file name", "filename", "name alone", "name only"] },
          ],
          forbidden: [
            { pattern: "re:\\bbenign\\b", say: "Authorization answers the second question, not the first. The rule did not catch a ransom note at all, so this is a false positive, not a benign positive." },
            { pattern: "re:\\btrue positive\\b(?![^.]{0,20}not)", say: "No ransom note, no renames, no deletions: nothing malicious happened." },
          ],
        },
        {
          id: "evidence", label: "Evidence references", maxWords: 60, placeholder: "Which record proves which part",
          checks: [
            { label: "The Sysmon FileCreate events on GPW-FS02 (Robocopy writing README.txt)", anyOf: ["sysmon", "event 11", "filecreate", "robocopy"] },
            { label: "The GPW-FS01 folder listing showing the same files", anyOf: ["gpw-fs01"] },
            { label: "No renames, deletions or DECRYPT names", anyOf: ["decrypt", "rename", "deletion", "no deletes"] },
            { label: "The change record", anyOf: ["CHG0047316"] },
          ],
        },
        {
          id: "tune", label: "Tuning request to detection engineering", maxWords: 50, placeholder: "Which condition to change, and how narrowly",
          checks: [
            { label: "Names a condition that separates a ransom note from a copied readme", anyOf: ["rename", "extension", "decrypt", "content", "same name on the source", "copied", "copy", "robocopy", "mirror", "bulk copy", "paired with", "together with", "and also"] },
          ],
          forbidden: [
            { pattern: "re:(exclude|suppress|whitelist|allowlist|exempt)[^.]{0,30}(gpw-fs02|the (whole )?(host|server))", say: "Excluding the whole server blinds the rule on the very host that holds the print jobs, where a real ransom note would land." },
            { pattern: "re:(disable|delete|turn off|remove)[^.]{0,15}(the )?rule", say: "The rule's target is right; its logic is too broad. Narrow the condition, do not switch the rule off." },
            { pattern: "re:(exclude|suppress|exempt|allowlist|whitelist)[^.]{0,30}adm-tlund", say: "Excluding an administrator account means an attacker using that account is never seen." },
          ],
        },
      ],
      solution: { slots: {
        class: "False positive, incorrect alert logic: the rule decides on the file name alone and fired on readme files copied by Robocopy.",
        evidence: "Sysmon event 11 on GPW-FS02 at 21:47, Robocopy.exe writing 64 README.txt; the same 64 files in the GPW-FS01 folder listing; no DECRYPT names, renames or deletions in Defender; copy run under CHG0047316.",
        tune: "Ask detection engineering to require file renames or new extensions in the same burst, or a DECRYPT name, before firing, instead of a README.txt name alone.",
      } },
      hint: "Three parts: what it is and why, where the proof is, and what should change in the rule.",
      where: "The rule's condition and Imogen's checks.",
      worked: "Classification: false positive, incorrect alert logic; the rule decides on file names alone and fired on readme files copied by Robocopy.exe. Evidence: Sysmon 11 on GPW-FS02 at 21:47 (64 README.txt by Robocopy.exe, adm-tlund); same files in the GPW-FS01 listing; no DECRYPT, renames or deletions in Defender; work under CHG0047316. Tuning: require renames or new extensions in the same burst, or DECRYPT names, before firing; no host or account exclusion.",
      debrief: "A closure note is the product of validation: a reviewer must reach the same verdict from the cited records alone. The tuning request fixes the cause, the rule's logic, without blinding it on the server or the admin account an attacker would use next.",
    },
  ],
};

showArtifactsOnReports(IRFP_CLOSURE);

/**
 * Room "ir-plan-team-raci" (Halloway Dental Group): the signature deliverable.
 *
 *   irraci-mx1  run row 4.4 at 03:15: who decides, who acts, who is consulted, which systems go
 *               dark, the deputy, then the work note that replaces the service desk "approval"
 *                                                                                   (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Nerys Penhallow, Incident Lead, Halloway Dental Group";

const ROLES = ["Incident lead", "Quillmark", "IT operations", "Practice Director", "Clinical Director", "Service desk"];

export const IRRACI_ROW44: MissionTask = {
  type: "mission",
  id: "irraci-mx1",
  heading: "Run Row 4.4 at 03:15 and Fix the Record",
  mentor: MENTOR,
  story: "03:15 UTC, 12 November. Nerys has stopped the isolation of HDG-HV02: the service desk's 03:09 note is not an approval under row 4.4. Now she needs the right people on the bridge, in the right order, and a work note that puts the record straight before anyone acts.",
  objective: "Set who decides, who acts and who is consulted, list what goes dark, pick the fallback, then write the work note.",
  artifacts: [
    {
      id: "cmdb", title: "ServiceNow CMDB, HDG-HV02 and its children", format: "mono",
      body: [
        "name         class                     runs on    service                         used by",
        "HDG-HV02     Hyper-V host (Windows)    -          -                               -",
        "HDG-PMS01    Virtual machine           HDG-HV02   Practice-management system      all 40 clinics",
        "HDG-IMG01    Virtual machine           HDG-HV02   Imaging server (X-ray images)   all 40 clinics",
        "HDG-DC01     Virtual machine           HDG-HV01   Domain controller               all sites",
      ].join("\n"),
    },
    {
      id: "contacts", title: "Printed contact sheet (extract)", format: "mono",
      body: [
        "Practice Director   Owen Sefton      deputy: Hilde Marsh (Finance Director)   call deputy after 10 minutes without answer",
        "Clinical Director   Dr Amara Leng    deputy: Dr Rhys Tal",
        "Incident lead       Nerys Penhallow  deputy: Callum Dray",
        "Service desk        night: Jae Park",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "row", xp: 30,
      prompt: "1. Read row 4.4 in the plan and the CMDB.\n2. Set the Accountable, the Responsible and every Consulted role.\n3. List every system that goes offline if HDG-HV02 is isolated.\n4. Name who Nerys calls if Owen Sefton does not answer in ten minutes.",
      artifactIds: ["cmdb", "contacts"],
      fields: [
        {
          id: "a", label: "Accountable (decides)", format: "choice", options: ROLES, accept: ["Practice Director"],
          coach: "Row 4.4 has exactly one A. It is not the person who asked, and not the person who typed a note.",
          traps: [{ value: "Service desk", say: "The service desk is Informed on row 4.4: it hears the outcome so it can answer clinics. Jae Park's 03:09 note approves nothing." }],
        },
        {
          id: "r", label: "Responsible (carries it out)", format: "choice", options: ROLES, accept: ["IT operations"],
          coach: "Row 4.4 gives the work to Halloway's own team, not to the MSSP.",
          traps: [{ value: "Quillmark", say: "Quillmark is R on row 4.2, a single clinic workstation. On row 4.4 it is Consulted: it recommends, IT operations acts." }],
        },
        {
          id: "c", label: "Consulted roles", format: "choice",
          options: [
            "Incident lead, Quillmark and the Clinical Director",
            "Incident lead, Quillmark and the service desk",
            "Quillmark and the Clinical Director only",
            "Everyone on the call: lead, Quillmark, Clinical Director, service desk",
          ],
          accept: ["Incident lead, Quillmark and the Clinical Director"],
          coach: "Three roles give an opinion before the decision on row 4.4.",
          traps: [
            { value: "Incident lead, Quillmark and the service desk", say: "Informed is one-way: the service desk is told afterwards, not asked before." },
            { value: "Everyone on the call: lead, Quillmark, Clinical Director, service desk", say: "Informed is one-way: the service desk is told afterwards, not asked before." },
            { value: "Quillmark and the Clinical Director only", say: "Row 4.4 has a third C: the incident lead is asked before the decision, because isolation changes the investigation." },
          ],
        },
        {
          id: "dark", label: "Systems that go offline", format: "set", item: "host", accept: ["HDG-PMS01", "HDG-IMG01"],
          coach: "Isolating a Hyper-V host blocks network traffic to every child virtual machine. Read the runs on column.",
          traps: [
            { value: "HDG-PMS01", say: "HDG-PMS01 is only one of the virtual machines on HDG-HV02. Read the CMDB again: the X-ray images go dark too." },
            { value: "HDG-DC01", item: true, say: "HDG-DC01 runs on HDG-HV01, a different host." },
          ],
        },
        {
          id: "deputy", label: "Call after ten minutes without an answer", format: "choice", options: ["Hilde Marsh", "Callum Dray", "Dr Amara Leng", "Jae Park"], accept: ["Hilde Marsh"],
          coach: "The deputy of the role that holds the A.",
        },
      ],
      hint: "Rows are decisions, columns are roles. Read across row 4.4 letter by letter.",
      where: "The RACI table in the second reading, the CMDB's runs on column and the contact sheet.",
      worked: "A: Practice Director (Owen Sefton; deputy Hilde Marsh after ten minutes). R: IT operations. C: incident lead, Quillmark, Clinical Director. I: service desk. Offline if HDG-HV02 is isolated: HDG-PMS01 and HDG-IMG01, practice management and X-rays in all 40 clinics.",
      debrief: "A RACI row turns a 03:00 argument into a lookup: one person decides, one team acts, the right people speak first. The CMDB tells the decider what the decision really costs: isolating a host isolates everything on it.",
    },
    {
      kind: "report", id: "note", xp: 20,
      prompt: "Write Nerys's 03:15 work note in INC0047215. It must stop anyone acting on the 03:09 entry and record what happens next.",
      slots: [
        {
          id: "void", label: "Status of the 03:09 entry", maxWords: 35, placeholder: "Why it is not an approval",
          checks: [
            { label: "Names row 4.4", anyOf: ["4.4"] },
            { label: "Says the service desk does not hold the A", anyOf: ["informed", "not an approval", "not approval", "does not approve", "cannot approve", "no authority", "not the accountable", "not accountable"] },
          ],
          forbidden: [{ pattern: "re:\\b(delete|remove|erase)\\b[^.]{0,30}(note|entry|03:09)", say: "Work notes are a journal. The 03:09 entry stays; a new entry says it is not an approval." }],
        },
        {
          id: "next", label: "What happens next", maxWords: 45, placeholder: "Who decides, who is consulted, what is at stake",
          checks: [
            { label: "Names the decider (Owen Sefton or the Practice Director)", anyOf: ["sefton", "practice director"] },
            { label: "Consults the Clinical Director", anyOf: ["leng", "clinical director"] },
            { label: "States both systems at stake", anyOf: ["re:pms01[\\s\\S]*img01|img01[\\s\\S]*pms01", "re:practice[- ]management[\\s\\S]*(x-ray|imaging)|(x-ray|imaging)[\\s\\S]*practice[- ]management"] },
            { label: "Nobody isolates until then", anyOf: ["no isolation", "not isolate", "do not isolate", "hold", "on hold", "until", "wait"] },
          ],
        },
      ],
      solution: { slots: {
        void: "The 03:09 service desk entry is not an approval: under row 4.4 the service desk is Informed only.",
        next: "Calling Owen Sefton (Practice Director, A) now, Dr Leng consulted on the bridge; isolating HDG-HV02 takes HDG-PMS01 and HDG-IMG01 offline in all clinics. No isolation until he decides.",
      } },
      hint: "First undo the false approval in writing, then say who decides and what is at stake.",
      where: "Row 4.4 and the CMDB.",
      worked: "03:15 N. Penhallow: The 03:09 entry is not an approval; the service desk is Informed on row 4.4. Calling Owen Sefton (Practice Director, A), with Dr Leng and Quillmark consulted on the bridge. Isolating HDG-HV02 takes HDG-PMS01 and HDG-IMG01 offline in all 40 clinics. No isolation until he decides; Hilde Marsh at 03:25 if no answer.",
      debrief: "The ticket is where authority is proven later. A note that names the row, the decider and the cost makes the 03:09 mistake harmless; deleting it would hide how close the team came to acting on it.",
    },
  ],
};

showArtifactsOnReports(IRRACI_ROW44);

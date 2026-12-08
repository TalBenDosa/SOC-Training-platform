import type { RoomExperience } from "./types";

// "Operation Day After" for the "quiet-installer-returns" room: the sequel to quiet-installer, a
// Windows case on the analysis workstation (src/lib/machine). RocketStack (fictional), the same
// laptop, collected again on the first morning after the first case was closed.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (Monday's letter), r2 (proving a fix) | r3 (Run keys, renames, config scope), q1,
// mt1 | m1 (did it hold) | m2 (the renamed start) | m3 (the Run value, the cleanup's blind spot) |
// m4 (the new channel, the missing Sysmon 3) | m5 (why each rule missed, ATT&CK), m6 (the Sigma
// rule) | m7 (the follow-up note), o1 (the three days: boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("quiet-installer-returns", src/lib/missions/machines/quietInstallerReturns.ts) with grep,
// chainsaw, hayabusa and evtx_dump, so the room has no arcade or field labs (mission rooms are
// exempt from the game mix, labIntegrity.test.ts). No films. Scene: its own island campus config
// (facilityquietinstallerreturns, scenes/facility/perRoom/quietInstallerReturns.tsx).

export const QUIET_INSTALLER_RETURNS: RoomExperience = {
  roomId: "quiet-installer-returns",
  codename: "Operation Day After",
  theme: "persistence",
  handler: { name: "Shira Golan", role: "SOC Lead, RocketStack Technologies" },
  briefing: [
    "Friday you closed the quiet-installer case. The task was deleted, the domain blocked, the folder gone.",
    "Monday 07:40 the hourly hash search matched the same laptop, under a name nobody knows.",
    "Of the six rules watching for it, only the hash search fired.",
    "Your own handover note and Monday's logs are on the workstation. Prove what held, find the way back in, and explain the silence.",
  ],
  mission: "On your analysis workstation: prove Friday's fix from the logs, find the renamed program and the Run value that brought it back, measure its new channel, explain why each detection stayed quiet, rewrite the rule, and send the follow-up.",
  estimate: "~95 min",
  look: { primary: "#7dd3fc", secondary: "#fdba74", warn: "#fb7185" },
  scene: "facilityquietinstallerreturns",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "Monday's Letter",
      topic: "The handover note · removal events 4699 and 141 · reading a cleanup in 4104 · proving absence · the collection gap",
      tagline: "Read your own note, then doubt it",
      building: "reception",
      taskIds: ["quiet-installer-returns-r1", "quiet-installer-returns-r2"],
    },
    {
      id: "blind",
      label: "Proof and Blind Spots",
      topic: "Run keys in Sysmon 13 · what a rename keeps · Sysmon config scope · rules that survive change",
      tagline: "Renamed, relocated, unlogged",
      building: "lab",
      taskIds: ["quiet-installer-returns-r3", "quiet-installer-returns-q1", "quiet-installer-returns-mt1"],
    },
    {
      id: "held",
      label: "Did It Hold?",
      topic: "4699 and 141 · the task's silence · the old name's last sighting",
      tagline: "Prove the fix",
      building: "archive",
      taskIds: ["quiet-installer-returns-m1"],
    },
    {
      id: "name",
      label: "A Name Nobody Knows",
      topic: "The hash that matched · Image versus OriginalFileName · the parent at logon",
      tagline: "What came back?",
      building: "vault",
      taskIds: ["quiet-installer-returns-m2"],
    },
    {
      id: "wayback",
      label: "The Way Back In",
      topic: "The Run value · written between collection and containment · the cleanup's Where-Object",
      tagline: "How did it start?",
      building: "control",
      taskIds: ["quiet-installer-returns-m3"],
    },
    {
      id: "channel",
      label: "Who It Talks to Now",
      topic: "Sysmon 22 for the new name · CNAME and address · the interval · no Sysmon 3, and why",
      tagline: "Who does it talk to now?",
      building: "factory",
      taskIds: ["quiet-installer-returns-m4"],
    },
    {
      id: "rules",
      label: "Quiet Rules",
      topic: "Five rules, five reasons · ATT&CK for what changed · a Sigma rule that survives a rename",
      tagline: "Why did nothing fire?",
      building: "office",
      taskIds: ["quiet-installer-returns-m5", "quiet-installer-returns-m6"],
    },
    {
      id: "followup",
      label: "The Follow-Up",
      topic: "The note to the incident manager · the three days in order",
      tagline: "Tell it straight",
      building: "ticket",
      taskIds: ["quiet-installer-returns-m7", "quiet-installer-returns-o1"],
      boss: true,
    },
  ],
};

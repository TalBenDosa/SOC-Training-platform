import type { RoomExperience } from "./types";

// "Operation Quiet Installer" for the "quiet-installer" room: a Windows case on the analysis
// workstation (src/lib/machine). RocketStack (fictional), a developer laptop's event logs.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter), r2 (EVTX, channels, EvtxECmd) | r3 (Chainsaw, Sigma, Hayabusa,
// ProcessGuid), q1, mt1 | m1 (the download) | m2 (installer, side-load) | m3 (the task) |
// m4 (the beacon) | m5 (Defender, ATT&CK, the finding), o1 (the timeline: boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("quiet-installer", src/lib/missions/machines/quietInstaller.ts) with grep, chainsaw, hayabusa
// and evtx_dump, so the room has no arcade or field labs (mission rooms are exempt from the game
// mix, labIntegrity.test.ts). No films. Scene: its own island campus config (facilityquietinstaller).

export const QUIET_INSTALLER: RoomExperience = {
  roomId: "quiet-installer",
  codename: "Operation Quiet Installer",
  theme: "evtx",
  handler: { name: "Shira Golan", role: "SOC Lead, RocketStack Technologies" },
  briefing: [
    "RocketStack. A cloud-native software company, mostly Macs, and fourteen Windows laptops not yet on the EDR.",
    "Thursday a developer installed a free PDF converter he found through a search ad. It worked.",
    "That afternoon Defender quarantined something and the alert closed as remediated. Friday, the laptop is still calling out.",
    "Shira Golan has LAP-021's event logs on your analysis workstation. Prove the whole chain, from the download to the beacon.",
  ],
  mission: "On your analysis workstation: find the download in the Mark of the Web, hash the installer, catch the side-loaded DLL, read the hidden task from 4698 and prove it fired, measure the beacon, show what Defender missed, then write the finding.",
  estimate: "~100 min",
  look: { primary: "#7dd3fc", secondary: "#fbbf24", warn: "#fb7185" },
  scene: "facilityquietinstaller",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The laptop and what is known · EVTX files and channels · Sysmon, 4698, Defender · the EvtxECmd CSV and its maps",
      tagline: "Read the letter, learn the logs",
      building: "reception",
      taskIds: ["quiet-installer-r1", "quiet-installer-r2"],
    },
    {
      id: "rules",
      label: "Rules and Pivots",
      topic: "Sigma rules · Chainsaw hunt and search · Hayabusa levels · the ProcessGuid pivot",
      tagline: "Let the rules point, then read",
      building: "lab",
      taskIds: ["quiet-installer-r3", "quiet-installer-q1", "quiet-installer-mt1"],
    },
    {
      id: "download",
      label: "The Download",
      topic: "Zone.Identifier · HostUrl and ReferrerUrl · the search ad",
      tagline: "Where did it come from?",
      building: "archive",
      taskIds: ["quiet-installer-m1"],
    },
    {
      id: "sideload",
      label: "The Borrowed Signature",
      topic: "The installer's hash · the .tmp child · an unsigned DLL in a signed program",
      tagline: "What really ran?",
      building: "vault",
      taskIds: ["quiet-installer-m2"],
    },
    {
      id: "task",
      label: "The Quiet Task",
      topic: "4698 TaskContent · logon trigger · TaskScheduler 119, 129, 200 · the parent after reboot",
      tagline: "How does it come back?",
      building: "control",
      taskIds: ["quiet-installer-m3"],
    },
    {
      id: "beacon",
      label: "The Steady Call",
      topic: "Sysmon 22 and 3 · CNAMEs · the vendor check versus the beacon · interval",
      tagline: "Who does it talk to?",
      building: "factory",
      taskIds: ["quiet-installer-m4"],
    },
    {
      id: "finding",
      label: "Remediated?",
      topic: "First execution in UTC · Defender 1116 and 1117 · ATT&CK · the finding · the timeline",
      tagline: "What did the AV miss?",
      building: "ticket",
      taskIds: ["quiet-installer-m5", "quiet-installer-o1"],
      boss: true,
    },
  ],
};

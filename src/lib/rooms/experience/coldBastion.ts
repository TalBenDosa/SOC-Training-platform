import type { RoomExperience } from "./types";

// "Operation Cold Bastion" for the "cold-bastion" room: the first case on the analysis
// workstation (src/lib/machine). MedCore Regional Hospital (fictional), its SSH jump host.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter), r2 (tools), q1 | m1 (the spray) | m2 (the way in, wtmp) |
// m3 (sudo to root, the new account) | m4 (persistence, ATT&CK, the finding: boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("cold-bastion", src/lib/missions/machines/coldBastion.ts), so the room has no arcade or
// field labs (mission rooms are exempt from the game mix, labIntegrity.test.ts). No films yet.
// Scene: the approved island campus (facilitycampus).

export const COLD_BASTION: RoomExperience = {
  roomId: "cold-bastion",
  codename: "Operation Cold Bastion",
  theme: "varlog",
  handler: { name: "Noor Willems", role: "Incident Response Lead, MedCore Regional Hospital" },
  briefing: [
    "MedCore Regional Hospital. Six facilities, 3,800 staff, and one Linux jump host in front of every clinical system.",
    "Overnight, monitoring flagged a spike of failed SSH logins on it. The alert closed itself before anyone looked.",
    "Noor Willems has the triage collection on your analysis workstation: logs, login records, the host's files.",
    "Work it like a real case: separate the attack from the noise, prove the way in, follow it to root and find every door left open.",
  ],
  mission: "On your analysis workstation: find the spray in auth.log, prove which password worked and when, rebuild the session from wtmp, follow the sudo rule to root, find the new account, the planted key and the cron job, then write the finding.",
  estimate: "~80 min",
  look: { primary: "#67e8f9", secondary: "#a5b4fc", warn: "#fca5a5" },
  scene: "facilitycoldbastion",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The host and what is known · auth.log messages · counting with grep, awk, sort, uniq · wtmp and last",
      tagline: "Read the letter, learn the tools",
      building: "reception",
      taskIds: ["cold-bastion-r1", "cold-bastion-r2", "cold-bastion-q1"],
    },
    {
      id: "spray",
      label: "The Spray",
      topic: "Failures per address · a spray beside the daily noise · how wide it went",
      tagline: "Who knocked, and with which names?",
      building: "lab",
      taskIds: ["cold-bastion-m1"],
    },
    {
      id: "wayin",
      label: "The Way In",
      topic: "Accepted logins · a tool, then a person · the session in wtmp",
      tagline: "Which password worked?",
      building: "vault",
      taskIds: ["cold-bastion-m2"],
    },
    {
      id: "root",
      label: "Root by the Side Door",
      topic: "sudo lines · a sudoers drop-in · a program that starts a shell · a new account",
      tagline: "How far did they get?",
      building: "control",
      taskIds: ["cold-bastion-m3"],
    },
    {
      id: "doors",
      label: "Every Door Closed",
      topic: "authorized_keys · cron.d · ATT&CK mapping · the finding",
      tagline: "What did they leave behind?",
      building: "ticket",
      taskIds: ["cold-bastion-m4"],
      boss: true,
    },
  ],
};

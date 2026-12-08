import type { RoomExperience } from "./types";

// "Drill: Logon Trail" for the "logon-trail-drill" room: a Field Drill (one environment, one brief,
// ten one-fact steps, no teaching readings) on the analysis workstation over two MedCore Security.evtx
// files (image "logon-trail-drill", src/lib/missions/machines/logonTrailDrill.ts), read with EvtxECmd.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (the brief) | m1 (the failures) | m2 (the guesser) | m3 (the way in) |
// m4 (the session) | m5 (the next hop: boss).
//
// Signature: one trail followed hop by hop through two hosts' CSVs: address, then account, then logon
// id, then account and time again on the next server. Missions are the graded practice (mission rooms
// are exempt from the game mix). Scene: the card hall, a hall of its own (facilitylogontraildrill).
// No films.

export const LOGON_TRAIL_DRILL: RoomExperience = {
  roomId: "logon-trail-drill",
  codename: "Drill: Logon Trail",
  theme: "evtx",
  handler: { name: "Ade Mensah", role: "SOC Analyst (night shift), MedCore" },
  briefing: [
    "MedCore Regional Hospital. Clinicians reach their desktops through one remote desktop server, day and night.",
    "On Saturday night it logged a run of failed logons from the VPN pool. Nobody raised a ticket.",
    "Ade Mensah copied two servers' Security logs to your workstation and wants ten facts.",
    "Parse, cut, count. Follow the trail from the first failure to the last share it opened.",
  ],
  mission: "On your analysis workstation: parse both Security logs with EvtxECmd, count the failures and their source, the names it tried and its client name, find the logon that worked and its type, its logon id and logoff, then follow the account to the file server and the share it opened.",
  estimate: "~40 min",
  look: { primary: "#a78bfa", secondary: "#5eead4", warn: "#fca5a5" },
  scene: "facilitylogontraildrill",
  layout: "facility",
  stations: [
    { id: "brief", label: "The Brief", topic: "Two servers' Security logs · EvtxECmd to CSV", tagline: "Ten questions, two logs", building: "reception", taskIds: ["logon-trail-drill-r1"] },
    { id: "failures", label: "The Failures", topic: "4625 · the EventId column · RemoteHost", tagline: "How many, from where?", building: "lab", taskIds: ["logon-trail-drill-m1"] },
    { id: "guesser", label: "The Guesser", topic: "Distinct names · WorkstationName", tagline: "How many names, which machine?", building: "archive", taskIds: ["logon-trail-drill-m2"] },
    { id: "wayin", label: "The Way In", topic: "4624 after the failures · two logons, seconds apart", tagline: "Which account opened?", building: "vault", taskIds: ["logon-trail-drill-m3"] },
    { id: "session", label: "The Session", topic: "TargetLogonId · 4647 and 4634", tagline: "When did it end?", building: "control", taskIds: ["logon-trail-drill-m4"] },
    { id: "hop", label: "The Next Hop", topic: "The file server's 4624 · 5140 share access", tagline: "Where did it go next? Then write the whole trail", building: "ticket", taskIds: ["logon-trail-drill-m5", "logon-trail-drill-m6"], boss: true },
  ],
};

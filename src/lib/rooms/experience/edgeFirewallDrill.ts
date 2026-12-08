import type { RoomExperience } from "./types";

// "Drill: Edge Firewall Night" for the "edge-firewall-drill" room: a Field Drill (one environment,
// one brief, ten one-fact steps, no teaching readings) on the analysis workstation over GlobalLogis's
// FortiGate forward-traffic log (image "edge-firewall-drill", src/lib/missions/machines/edgeFirewallDrill.ts).
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (the brief) | m1 (the gate) | m2 (the sweep) | m3 (SMB going out) |
// m4 (the steady caller) | m5 (the big send: boss).
//
// Signature: the whole room is one log and the text tools; every station is two counts or reads on
// the same file, against the clock the learner keeps for themselves. Missions are the graded practice
// (mission rooms are exempt from the game mix). Scene: an island campus of its own
// (facilityedgefirewalldrill). No films.

export const EDGE_FIREWALL_DRILL: RoomExperience = {
  roomId: "edge-firewall-drill",
  codename: "Drill: Edge Firewall Night",
  theme: "fwlogs",
  handler: { name: "Lena Hofmann", role: "SOC Shift Lead, GlobalLogis" },
  briefing: [
    "GlobalLogis Distribution. Warehouses that never sleep, and one FortiGate between them and the internet.",
    "Last night the edge firewall logged every session it saw. Nobody read it.",
    "Lena Hofmann needs ten facts from that log before the morning handover.",
    "One file, your text tools, ten answers. Fast, and exact.",
  ],
  mission: "On your analysis workstation: count the denials and the source behind most of them, measure the port sweep and the port that answered, find the PC trying SMB to the internet, the PC calling one address all night, and the night's largest upload.",
  estimate: "~35 min",
  look: { primary: "#fb923c", secondary: "#67e8f9", warn: "#f87171" },
  scene: "facilityedgefirewalldrill",
  layout: "facility",
  stations: [
    { id: "brief", label: "The Brief", topic: "The night's log · the README · the policy list", tagline: "Ten questions, one log", building: "reception", taskIds: ["edge-firewall-drill-r1"] },
    { id: "gate", label: "The Gate", topic: "action=\"deny\" · grep -c · grep -o srcip · uniq -c", tagline: "How many, and who knocked hardest?", building: "lab", taskIds: ["edge-firewall-drill-m1"] },
    { id: "sweep", label: "The Sweep", topic: "Distinct dstport · retries · client-rst on an open port", tagline: "How wide, and what answered?", building: "archive", taskIds: ["edge-firewall-drill-m2"] },
    { id: "smb", label: "SMB Going Out", topic: "srcintfrole=\"lan\" · dstport=445 · policy 7", tagline: "Who talks SMB to the internet?", building: "vault", taskIds: ["edge-firewall-drill-m3"] },
    { id: "caller", label: "The Steady Caller", topic: "tcp/8443 · a ten-minute rhythm · srcname", tagline: "What calls out like a clock?", building: "control", taskIds: ["edge-firewall-drill-m4"] },
    { id: "send", label: "The Big Send", topic: "sentbyte · sed -E and sort -nr · leaving out the scheduled backup", tagline: "Where did the gigabytes go? Then sort the whole night", building: "ticket", taskIds: ["edge-firewall-drill-m5", "edge-firewall-drill-m6"], boss: true },
  ],
};

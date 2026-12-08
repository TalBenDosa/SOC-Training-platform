import type { RoomExperience } from "./types";

// "Drill: Monday Queue" for the "siem-queue-drill" room: a Field Drill (one environment, one brief,
// ten one-fact steps, no teaching readings) in NexaCorp's Sentinel workspace (dataset
// "siem-queue-drill", src/lib/missions/datasets/siemQueueDrill.ts): SecurityIncident, SecurityAlert,
// SigninLogs. Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (the brief) | m1 (the queue) | m2 (first pick) | m3 (behind the incident) |
// m4 (how it failed) | m5 (the noise: boss).
//
// Signature: the queue as a change log: every station starts from each incident's latest row or from
// the sign-ins behind it, and three steps are graded on a second copy of the workspace. Missions are
// the graded practice (mission rooms are exempt from the game mix). Scene: the card hall, a hall of its
// own (facilitysiemqueuedrill). No films.

export const SIEM_QUEUE_DRILL: RoomExperience = {
  roomId: "siem-queue-drill",
  codename: "Drill: Monday Queue",
  theme: "siem",
  handler: { name: "Priya Raman", role: "SOC Shift Lead, NexaCorp" },
  briefing: [
    "NexaCorp, Monday, 08:30. The weekend left the Sentinel queue full.",
    "Some incidents were closed, some were picked up, some nobody touched.",
    "Priya Raman wants ten facts before the stand-up.",
    "One workspace, your queries, ten answers. Fast, and exact.",
  ],
  mission: "In the Sentinel workspace: count the incidents and list the untouched ones, pick the High one and count its alerts, find the spraying address and the account it got into, its main error code and its reach, then the noisiest rule and the false-positive closures.",
  estimate: "~35 min",
  look: { primary: "#60a5fa", secondary: "#fde047", warn: "#fb7185" },
  scene: "facilitysiemqueuedrill",
  layout: "facility",
  stations: [
    { id: "brief", label: "The Brief", topic: "SecurityIncident, SecurityAlert, SigninLogs", tagline: "Ten questions, one workspace", building: "reception", taskIds: ["siem-queue-drill-r1"] },
    { id: "queue", label: "The Queue", topic: "dcount · arg_max per IncidentNumber · Status New", tagline: "How big, and what is untouched?", building: "lab", taskIds: ["siem-queue-drill-m1"] },
    { id: "pick", label: "First Pick", topic: "Severity and owner · AdditionalData.alertsCount", tagline: "Which one first?", building: "archive", taskIds: ["siem-queue-drill-m2"] },
    { id: "behind", label: "Behind the Incident", topic: "dcount of accounts per address · ResultType 0", tagline: "Who sprayed, and who fell?", building: "vault", taskIds: ["siem-queue-drill-m3"] },
    { id: "failed", label: "How It Failed", topic: "ResultType 50126, 50053, 50034 · accounts tried", tagline: "What did Entra say?", building: "control", taskIds: ["siem-queue-drill-m4"] },
    { id: "noise", label: "The Noise", topic: "Alerts per rule · FalsePositive closures on the latest row", tagline: "What do we tune?", building: "ticket", taskIds: ["siem-queue-drill-m5"], boss: true },
  ],
};

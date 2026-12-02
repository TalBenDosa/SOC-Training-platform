// Learner report (Phishing Analysis): after Control Room they stepped back into
// The Archive, and Sorting Plant and Control Room were locked again. A replay
// re-opens the station's tasks; that must never lock stations already reached.
import { describe, it, expect } from "vitest";
import { computeHubStations } from "./hubStations";
import { PHISHING_ANALYSIS } from "@/lib/rooms/experience/phishingAnalysis";
import { registeredExperienceRoomIds, getRoomExperience } from "@/lib/rooms/experience";
import { ROOMS } from "@/data/rooms";

const stations = PHISHING_ANALYSIS.stations;
const ids = (labels: string[]) => new Set(stations.filter(s => labels.includes(s.label)).flatMap(s => s.taskIds));
const statusOf = (hub: ReturnType<typeof computeHubStations>) => Object.fromEntries(hub.map(h => [h.label, h.status]));

describe("mission board locks", () => {
  it("a fresh room opens only the first station", () => {
    const s = statusOf(computeHubStations(stations, new Set(), {}));
    expect(s["The Archive"]).toBe("open");
    expect(s["Sorting Plant"]).toBe("locked");
  });

  it("replaying The Archive keeps every station already reached open", () => {
    // Cleared Archive..Evidence Lab, half-way through Control Room, then Archive re-opened by a replay.
    const done = ids(["Sorting Plant", "Triage Office", "Evidence Lab"]);
    done.add("phishing-qf1");
    const s = statusOf(computeHubStations(stations, done, {}));
    expect(s["The Archive"]).toBe("open");
    expect(s["Sorting Plant"]).toBe("cleared");
    expect(s["Control Room"]).toBe("open");
    expect(s["Close the Ticket"]).toBe("locked");
  });

  it("a replayed station with stars on this device does not lock the next one", () => {
    const s = statusOf(computeHubStations(stations, new Set(), { [stations[0].id]: 2 }));
    expect(s["The Archive"]).toBe("open");
    expect(s["Sorting Plant"]).toBe("open");
    expect(s["Triage Office"]).toBe("locked");
  });

  it("in every Operation room, re-opening any one station never locks another station", () => {
    const rooms = registeredExperienceRoomIds();
    expect(rooms.length).toBeGreaterThan(10);
    for (const roomId of rooms) {
      const room = ROOMS.find(r => r.id === roomId);
      if (!room) continue;
      const st = getRoomExperience(roomId, room.tasks.map(t => t.id))?.stations ?? [];
      const all = st.flatMap(s => s.taskIds);
      for (const replay of st) {
        const done = new Set(all.filter(id => !replay.taskIds.includes(id)));
        const locked = computeHubStations(st, done, {}).filter(h => h.status === "locked");
        expect(locked.map(h => `${roomId}/${h.label}`)).toEqual([]);
      }
    }
  });
});

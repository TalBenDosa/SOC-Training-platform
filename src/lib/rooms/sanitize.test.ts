// Guard: the room page payload carries no answer-bearing event metadata.
//
// The room review (2026-12-08) found that sanitizeRoom passed each log event
// through whole, so `description` (often the verdict in words) and
// `mitre_technique` / `mitre_tactic` (the answer to proto-la1, mitre-la1 and
// every "which technique" question) sat in the SSR payload although no player
// renders them. Events are now cut down to CLIENT_EVENT_FIELDS. This test walks
// every built-in room so the leak cannot come back through a new task type, a
// new event field or a new place that carries an event.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { sanitizeRoom, sanitizeEvent, CLIENT_EVENT_FIELDS } = await import("./sanitize");

const ALLOWED = new Set<string>(CLIENT_EVENT_FIELDS);
/** Fields that state or narrow an answer. Named here too, so a widened allowlist fails loudly. */
const FORBIDDEN = ["description", "mitre_technique", "mitre_tactic", "expected_verdict", "fp_explanation", "it_context", "severity", "rule"];

/** Every object in the payload that looks like a TelemetryEvent (has `raw` and `event_type`). */
function eventsIn(node: unknown, path: string, out: { path: string; ev: Record<string, unknown> }[] = []) {
  if (Array.isArray(node)) node.forEach((n, i) => eventsIn(n, `${path}[${i}]`, out));
  else if (node && typeof node === "object") {
    const o = node as Record<string, unknown>;
    if ("raw" in o && "event_type" in o) out.push({ path, ev: o });
    // Do not descend into the native record: its own keys are vendor fields, not event metadata.
    for (const [k, v] of Object.entries(o)) if (k !== "raw") eventsIn(v, `${path}.${k}`, out);
  }
  return out;
}

describe("sanitizeRoom: events reach the browser without answer metadata", () => {
  it("every event in every room payload carries only the rendered fields", () => {
    const bad: string[] = [];
    let seen = 0;
    for (const room of ROOMS) {
      const safe = sanitizeRoom(room);
      for (const { path, ev } of eventsIn(safe.tasks, room.id)) {
        seen++;
        const extra = Object.keys(ev).filter(k => !ALLOWED.has(k));
        if (extra.length) bad.push(`${path}: ${extra.join(", ")}`);
      }
    }
    expect(seen).toBeGreaterThan(100);
    expect(bad).toEqual([]);
  });

  it("the allowlist never admits an answer-bearing field", () => {
    for (const f of FORBIDDEN) expect(ALLOWED.has(f), f).toBe(false);
  });

  it("no sanitized event still carries a source event's description or ATT&CK mapping", () => {
    const bad: string[] = [];
    for (const room of ROOMS) {
      for (const { path, ev } of eventsIn(sanitizeRoom(room).tasks, room.id)) {
        const json = JSON.stringify({ ...ev, raw: undefined });
        for (const k of ["description", "mitre_technique", "mitre_tactic"]) if (json.includes(`"${k}"`)) bad.push(`${path}: ${k}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it("keeps what the players render, and the flag's log choice (undefined vs null)", () => {
    const ev = {
      id: "e1", ts: "2026-01-01T00:00:00Z", source: "edr", vendor: "Acme", event_type: "process_create", hostname: "h1",
      description: "Attacker ran mimikatz", mitre_technique: "T1003.001", raw: { a: 1 }, it_verify_message: "No ticket",
    } as unknown as Parameters<typeof sanitizeEvent>[0];
    expect(sanitizeEvent(ev)).toEqual({ id: "e1", ts: "2026-01-01T00:00:00Z", source: "edr", vendor: "Acme", event_type: "process_create", hostname: "h1", raw: { a: 1 }, it_verify_message: "No ticket" });

    const room = {
      ...ROOMS[0],
      tasks: [
        { type: "flag", id: "f-none", prompt: "p", answer: "x", xp: 1, event: null },
        { type: "flag", id: "f-auto", prompt: "p", answer: "x", xp: 1 },
        { type: "flag", id: "f-pin", prompt: "p", answer: "x", xp: 1, event: ev },
      ],
    } as unknown as Parameters<typeof sanitizeRoom>[0];
    const [none, auto, pin] = sanitizeRoom(room).tasks as unknown as { event?: unknown }[];
    expect(none.event).toBeNull();
    expect("event" in auto).toBe(false);
    expect(pin.event).toEqual(sanitizeEvent(ev));
  });
});

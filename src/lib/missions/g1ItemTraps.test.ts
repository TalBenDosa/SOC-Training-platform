// Engine gap G1: per-item traps on `set` fields. A trap with `item: true` fires when ONE item of the
// learner's set matches its value (under the field's per-item normaliser); a trap without it keeps the
// old whole-set behaviour. Traps are server-only: the sanitized mission never carries them.
import { describe, it, expect } from "vitest";
import { gradeMissionStep } from "./grade";
import { sanitizeMission } from "./sanitize";
import type { MissionField, MissionTask } from "./types";

const HOSTS: MissionField = {
  id: "hosts", label: "Affected hosts", format: "set", item: "host",
  accept: ["KC-WS0412", "KC-SRV07"],
  coach: "Go back to the logon events and list every host the stolen account touched.",
  traps: [
    { value: "KC-WS0412", say: "WHOLE-SET: one host is missing." },
    { value: "KC-JMP01", say: "ITEM-JMP: KC-JMP01 is the admins' jump host; that logon is the scheduled backup.", item: true },
    { value: "KC-DC02", say: "ITEM-DC: KC-DC02 answered the Kerberos request; it was not logged on to.", item: true },
  ],
};

const IPS: MissionField = {
  id: "ips", label: "Attacker IPs", format: "set", item: "ip",
  accept: ["203.0.113.10", "203.0.113.11"],
  coach: "List the IPs that signed in as the account from outside.",
  traps: [{ value: "10.10.1.25", say: "ITEM-RELAY: 10.10.1.25 is your own mail relay.", item: true }],
};

const task = {
  type: "mission", id: "g1-test", title: "G1 test",
  steps: [{ kind: "fields", id: "s1", prompt: "List them.", fields: [HOSTS, IPS], xp: 10, hint: "h", where: "w", worked: "worked answer text here", debrief: "debrief" }],
} as unknown as MissionTask;

const RIGHT_IPS = "203.0.113.10, 203.0.113.11";

function sayFor(values: Record<string, string>, id: string) {
  const g = gradeMissionStep(task, 0, { values }, 1, 0);
  if (!g.ok) throw new Error(g.error);
  const per = (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(p => p.id === id)!;
  return { correct: g.correct, ok: per.ok, say: per.say };
}

describe("G1 per-item set traps", () => {
  it("an item trap fires when one wrong item is added to a right list", () => {
    const r = sayFor({ hosts: "KC-WS0412, KC-SRV07, KC-JMP01", ips: RIGHT_IPS }, "hosts");
    expect(r.ok).toBe(false);
    expect(r.say).toMatch(/^ITEM-JMP/);
  });

  it("the whole-set trap is unchanged and wins over item traps", () => {
    expect(sayFor({ hosts: "KC-WS0412", ips: RIGHT_IPS }, "hosts").say).toMatch(/^WHOLE-SET/);
    // A whole-set trap does not fire per item: KC-WS0412 inside a longer list is not that trap.
    expect(sayFor({ hosts: "KC-WS0412, KC-OTHER9", ips: RIGHT_IPS }, "hosts").say).toBe(HOSTS.coach);
  });

  it("no trap fires when no trap item is present: the field's coach is shown", () => {
    expect(sayFor({ hosts: "KC-WS0412, KC-SRV99", ips: RIGHT_IPS }, "hosts").say).toBe(HOSTS.coach);
  });

  it("several matching item traps: the first written is shown, one message per field", () => {
    expect(sayFor({ hosts: "KC-DC02, KC-JMP01, KC-SRV07", ips: RIGHT_IPS }, "hosts").say).toMatch(/^ITEM-JMP/);
    expect(sayFor({ hosts: "KC-DC02; KC-SRV07", ips: RIGHT_IPS }, "hosts").say).toMatch(/^ITEM-DC/);
  });

  it("normalisation is applied per item: case, FQDN, refang, port", () => {
    expect(sayFor({ hosts: "kc-ws0412\nkc-srv07\nkc-jmp01.corp.example", ips: RIGHT_IPS }, "hosts").say).toMatch(/^ITEM-JMP/);
    expect(sayFor({ hosts: "KC-WS0412, KC-SRV07", ips: "203.0.113[.]10, 203.0.113.11, 10[.]10[.]1[.]25:25" }, "ips").say).toMatch(/^ITEM-RELAY/);
  });

  it("a right answer fires nothing, in any spelling", () => {
    const g = gradeMissionStep(task, 0, { values: { hosts: "kc-srv07; KC-WS0412.", ips: "203.0.113[.]11\n203.0.113.10" } }, 1, 0);
    expect(g.ok && g.correct).toBe(true);
    const per = g.ok ? g.reveal.fields as { say?: string }[] : [];
    expect(per.every(p => p.say === undefined)).toBe(true);
  });

  it("coaching never carries an accepted value", () => {
    const r = sayFor({ hosts: "KC-JMP01", ips: RIGHT_IPS }, "hosts");
    expect(r.say).toMatch(/^ITEM-JMP/);
    for (const a of HOSTS.accept) expect(r.say!.includes(a)).toBe(false);
  });

  it("an item trap whose value is accepted never fires (defence in depth)", () => {
    const bad = { ...HOSTS, traps: [{ value: "kc-srv07", say: "LEAK", item: true }] };
    const t = { ...task, steps: [{ ...task.steps[0], fields: [bad, IPS] }] } as unknown as MissionTask;
    const g = gradeMissionStep(t, 0, { values: { hosts: "KC-SRV07", ips: RIGHT_IPS } }, 1, 0);
    const per = g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(p => p.id === "hosts")! : null;
    expect(per?.say).toBe(HOSTS.coach);
  });

  it("the sanitized mission holds no traps, item traps included", () => {
    const safe = JSON.stringify(sanitizeMission(task));
    for (const k of ['"traps"', '"accept"', '"coach"', "ITEM-JMP", "ITEM-DC", "ITEM-RELAY", "WHOLE-SET", "KC-JMP01", "10.10.1.25"]) {
      expect(safe.includes(k), `leaks ${k}`).toBe(false);
    }
  });
});

describe("whole-set traps compare as a set", () => {
  const TWO: MissionField = {
    id: "hosts", label: "Affected hosts", format: "set", item: "host",
    accept: ["KC-WS0412", "KC-SRV07", "KC-SRV08"],
    coach: "COACH",
    traps: [{ value: "KC-WS0412, KC-SRV07", say: "WHOLE-TWO: one host is missing." }],
  };
  const t2 = { ...task, steps: [{ ...task.steps[0], fields: [TWO] }] } as unknown as MissionTask;
  const say = (hosts: string) => {
    const g = gradeMissionStep(t2, 0, { values: { hosts } }, 1, 0);
    if (!g.ok) throw new Error(g.error);
    return (g.reveal.fields as { say?: string }[])[0].say;
  };
  it("fires in the written order, another order and another case", () => {
    expect(say("KC-WS0412, KC-SRV07")).toMatch(/^WHOLE-TWO/);
    expect(say("KC-SRV07, KC-WS0412")).toMatch(/^WHOLE-TWO/);
    expect(say("kc-srv07; kc-ws0412")).toMatch(/^WHOLE-TWO/);
  });
  it("does not fire on a different set", () => {
    expect(say("KC-SRV07, KC-SRV09")).toBe("COACH");
  });
});

import { describe, expect, it } from "vitest";
import { KILL_CHAIN, killChainCells, killChainPhase } from "./killChain";
import { TACTICS } from "@/lib/mitre/attack";

const step = (stage: string, foundS: number | null = null) => ({ stage, found: foundS != null, foundS });

describe("Cyber Kill Chain mapping for the shift report", () => {
  it("every ATT&CK enterprise tactic lands on a phase", () => {
    for (const t of TACTICS) expect(killChainPhase(t.name), t.name).not.toBeNull();
  });

  it("maps the usual tactics to the usual phases", () => {
    expect(killChainPhase("Initial Access")).toBe("Delivery");
    expect(killChainPhase("Execution")).toBe("Exploitation");
    expect(killChainPhase("Persistence")).toBe("Installation");
    expect(killChainPhase("Command and Control")).toBe("Command & Control");
    expect(killChainPhase("Exfiltration")).toBe("Actions on Objectives");
    expect(killChainPhase("")).toBeNull();
  });

  it("seven cells in order; caught at the phase of the step acted on first in time", () => {
    const { cells, caughtAt } = killChainCells([step("Initial Access"), step("Execution", 400), step("Command and Control", 300), step("Exfiltration")]);
    expect(cells.map(c => c.phase)).toEqual([...KILL_CHAIN]);
    expect(caughtAt).toBe("Command & Control");
    expect(cells.find(c => c.phase === "Delivery")).toMatchObject({ steps: 1, found: 0 });
    expect(cells.find(c => c.phase === "Weaponization")).toMatchObject({ steps: 0 });
  });

  it("an untagged step takes its neighbour's phase; nothing found means not caught", () => {
    const { phaseOf, caughtAt } = killChainCells([step(""), step("Discovery"), step(""), step("Collection")]);
    expect(phaseOf).toEqual(Array(4).fill("Actions on Objectives"));
    expect(caughtAt).toBeNull();
  });
});

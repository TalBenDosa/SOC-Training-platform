// Learner report (Email Security, last task): the flag said "the email log above" while
// Operation Mode drew the log below it. Both task views now draw a flag's evidence above
// its question, so a flag prompt may only say "below" about data it carries itself
// (a table or record pasted into the prompt after a line break).
import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { ROOMS } from "@/data/rooms";

describe("flag prompts point at their evidence correctly", () => {
  it("no flag prompt says its evidence is below unless the prompt carries it", () => {
    const wrong: string[] = [];
    for (const room of ROOMS) {
      for (const task of room.tasks) {
        if (task.type !== "flag") continue;
        const ownData = task.prompt.includes("\n");
        if (!ownData && /\bbelow\b/i.test(task.prompt)) wrong.push(`${room.id}/${task.id}: ${task.prompt.slice(0, 90)}`);
      }
    }
    expect(wrong).toEqual([]);
  });

  it("Operation Mode draws the case evidence before the flag question", () => {
    const src = readFileSync("src/components/operation/mechanics/VaultKeypad.tsx", "utf8");
    const evidence = src.indexOf("Case evidence");
    const prompt = src.indexOf("{task.prompt}");
    expect(evidence).toBeGreaterThan(-1);
    expect(prompt).toBeGreaterThan(evidence);
  });
});

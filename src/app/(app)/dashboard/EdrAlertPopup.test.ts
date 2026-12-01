import { describe, expect, it } from "vitest";
import { newEdrAlertIds } from "./EdrAlertPopup";

const row = (id: string, edr_pop: "killed" | "quarantined" | "blocked" | "isolated" | "active" | null) => ({ id, edr_pop });

describe("newEdrAlertIds", () => {
  it("pops only the rows the server marked (prevention, isolation or active threat), oldest first", () => {
    const rows = [row("a", "quarantined"), row("b", null), row("c", "active"), row("d", null), row("e", "killed")];
    expect(newEdrAlertIds(rows, new Set())).toEqual(["a", "c", "e"]);
  });
  it("never pops the same row twice", () => {
    expect(newEdrAlertIds([row("a", "blocked"), row("c", "isolated")], new Set(["a"]))).toEqual(["c"]);
  });
});

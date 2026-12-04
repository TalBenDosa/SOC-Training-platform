// The floating mission card must never cover the action buttons of a console slide panel
// (Case history's Comment button sits at the panel's bottom right, where the card used to sit).
import { describe, it, expect } from "vitest";
import { CARD_GAP, placeCard } from "./cardPlacement";

const VW = 1440;

describe("placeCard", () => {
  it("no panel open: the card stays on the learner's side", () => {
    expect(placeCard("right", null, VW, 400)).toEqual({ side: "right", offset: CARD_GAP });
    expect(placeCard("left", null, VW, 400)).toEqual({ side: "left", offset: CARD_GAP });
  });

  it("a right panel open: the open card docks just left of it and never overlaps it", () => {
    const panelLeft = VW - 520;
    const p = placeCard("right", panelLeft, VW, 400);
    expect(p.side).toBe("right");
    const cardRight = VW - p.offset;
    expect(cardRight).toBeLessThanOrEqual(panelLeft - CARD_GAP);
    expect(cardRight - 400).toBeGreaterThanOrEqual(CARD_GAP);
  });

  it("the folded card docks beside the panel too", () => {
    const panelLeft = VW - 520;
    const p = placeCard("right", panelLeft, VW, 120);
    expect(VW - p.offset).toBeLessThanOrEqual(panelLeft - CARD_GAP);
  });

  it("no room beside the panel: the card goes to the left edge", () => {
    expect(placeCard("right", 380, 800, 400)).toEqual({ side: "left", offset: CARD_GAP });
  });

  it("the learner's left choice is kept while a right panel is open", () => {
    expect(placeCard("left", VW - 520, VW, 400)).toEqual({ side: "left", offset: CARD_GAP });
  });

  it("a panel off screen counts as closed", () => {
    expect(placeCard("right", VW, VW, 400)).toEqual({ side: "right", offset: CARD_GAP });
  });
});

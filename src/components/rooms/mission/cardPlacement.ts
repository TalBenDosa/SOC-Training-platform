// Where the floating mission card sits over the console. The console's slide panels (Case history,
// Tasks, Run action, the incident preview) open on the right edge, full height, with their action
// buttons at the bottom right: exactly where the card sits. So when such a panel is open the card
// docks just left of it, and if the card no longer fits there it goes to the left edge.

export const CARD_GAP = 16;

export type CardPlacement = { side: "left" | "right"; offset: number };

/**
 * @param side       the side the learner chose (the card's move button)
 * @param panelLeft  the left edge of the leftmost open right-anchored panel, or null when none is open
 * @param viewport   the window width
 * @param cardWidth  the card's current width (folded or open)
 */
export function placeCard(side: "left" | "right", panelLeft: number | null, viewport: number, cardWidth: number): CardPlacement {
  if (side === "left" || panelLeft === null || panelLeft >= viewport) return { side, offset: CARD_GAP };
  const offset = viewport - panelLeft + CARD_GAP;
  // Fits between the left edge and the panel: dock beside the panel.
  if (viewport - offset - cardWidth >= CARD_GAP) return { side: "right", offset };
  // No room beside the panel (narrow window or a wide panel): the left edge is the only free place.
  return { side: "left", offset: CARD_GAP };
}

/** The left edge of the leftmost open console slide panel, or null. */
export function openPanelLeft(doc: Document): number | null {
  let left: number | null = null;
  doc.querySelectorAll<HTMLElement>(".st-panel").forEach(el => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return;
    if (left === null || r.left < left) left = r.left;
  });
  return left;
}

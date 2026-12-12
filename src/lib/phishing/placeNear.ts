/**
 * Places a floating box (the label picker, a tour card) next to an anchor without covering it:
 * below, then above, then to the right, then to the left; on a phone with no room anywhere it takes
 * the larger side and scrolls inside. Pure, so it is tested without a browser.
 */
export interface Rect { top: number; bottom: number; left: number; right: number }
export interface Placement { left: number; top: number; width: number; maxHeight?: number; side: "below" | "above" | "right" | "left" }

export function placeNear(anchor: Rect, box: { height: number; width: number }, view: { width: number; height: number }, gap = 8, margin = 12): Placement {
  const vw = view.width, vh = view.height, r = anchor;
  const width = Math.min(box.width, vw - margin * 2);
  const h = box.height;
  let left = Math.min(Math.max(margin, r.left), vw - width - margin);
  const below = vh - margin - (r.bottom + gap), above = r.top - gap - margin;
  if (h <= below) return { left, top: r.bottom + gap, width, side: "below" };
  if (h <= above) return { left, top: r.top - gap - h, width, side: "above" };
  const sideTop = Math.max(margin, Math.min(vh - h - margin, r.top));
  if (r.right + gap + width <= vw - margin) return { left: r.right + gap, top: sideTop, width, side: "right" };
  if (r.left - gap - width >= margin) return { left: r.left - gap - width, top: sideTop, width, side: "left" };
  left = Math.min(Math.max(margin, r.left), vw - width - margin);
  if (below >= above) { const maxHeight = Math.max(160, below); return { left, top: r.bottom + gap, width, maxHeight, side: "below" }; }
  const maxHeight = Math.max(160, above);
  return { left, top: r.top - gap - maxHeight, width, maxHeight, side: "above" };
}

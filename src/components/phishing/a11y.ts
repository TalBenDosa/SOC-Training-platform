"use client";
/** Small accessibility helpers shared by the decision sheet, the tour, the menu and the demo player. */
import { useEffect, useState, type RefObject } from "react";

/** True when the media query matches; false on the server and before the first effect. */
export function useMediaQuery(q: string): boolean {
  const [on, setOn] = useState(false);
  useEffect(() => {
    const m = window.matchMedia(q);
    const f = () => setOn(m.matches);
    f();
    m.addEventListener("change", f);
    return () => m.removeEventListener("change", f);
  }, [q]);
  return on;
}

export const prefersReducedMotion = (): boolean =>
  typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Tab and Shift+Tab cycle inside `ref` while `active`. Focus inside an element matching `allow` (a popover on top) is left alone. */
export function useFocusTrap(ref: RefObject<HTMLElement | null>, active: boolean, allow?: string): void {
  useEffect(() => {
    if (!active) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || !ref.current) return;
      if (allow && (document.activeElement as HTMLElement | null)?.closest(allow)) return;
      const els = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(el => el.offsetParent !== null || el === document.activeElement);
      if (!els.length) { e.preventDefault(); return; }
      const first = els[0], last = els[els.length - 1];
      const inside = ref.current.contains(document.activeElement);
      if (e.shiftKey && (document.activeElement === first || !inside)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !inside)) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [ref, active, allow]);
}

/**
 * Makes everything on the page inert except `keep` (and their ancestors): for each ancestor of a kept
 * element, its siblings that hold no kept element get `inert`. Returns the undo. Elements added later
 * (a popover portalled to <body>) stay active.
 */
export function inertOutside(keep: (Element | null | undefined)[]): () => void {
  const kept = keep.filter((x): x is Element => !!x);
  const changed: Element[] = [];
  const holdsKept = (el: Element) => kept.some(k => el === k || el.contains(k));
  const seen = new Set<Element>();
  for (const k of kept) {
    let node: Element | null = k;
    while (node && node !== document.body) {
      const parent: Element | null = node.parentElement;
      if (!parent || seen.has(parent)) { node = parent; continue; }
      seen.add(parent);
      for (const sib of Array.from(parent.children)) {
        if (holdsKept(sib) || sib.hasAttribute("inert") || sib.tagName === "SCRIPT") continue;
        sib.setAttribute("inert", "");
        changed.push(sib);
      }
      node = parent;
    }
  }
  return () => changed.forEach(el => el.removeAttribute("inert"));
}

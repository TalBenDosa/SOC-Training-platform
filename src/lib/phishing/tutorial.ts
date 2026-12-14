/**
 * The practice case (Tal 2026-12-12): one hidden, unscored case that the tour, the "How it works"
 * menu and the demo film use. It is never listed, never in the case order, never recorded in
 * progress and never credited with XP. Client-safe: only the id lives here.
 */
export const PHISH_TUTORIAL_ID = "how-it-works";
export const isPhishTutorial = (id: string): boolean => id === PHISH_TUTORIAL_ID;

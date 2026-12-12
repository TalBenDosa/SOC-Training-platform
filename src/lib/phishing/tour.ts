/**
 * Onboarding for /phishing (research/phishing/ONBOARDING-SPEC.md, Tal 2026-12-12): one vocabulary
 * for the flow bar, the list strip, the guided tour and the demo film, so the four step names
 * never drift. Interface only: nothing here names an indicator or hints at a verdict.
 */
export interface FlowStep { n: 1 | 2 | 3 | 4; name: string; short: string; line: string }

export const FLOW_STEPS: readonly FlowStep[] = [
  { n: 1, name: "Read the report", short: "Read", line: "Read the ticket and the message." },
  { n: 2, name: "Mark evidence", short: "Mark", line: "Click any part and say what it shows." },
  { n: 3, name: "Check with tools", short: "Check", line: "Look things up to back up your marks." },
  { n: 4, name: "Decide and respond", short: "Decide", line: "Choose a verdict and your actions." },
];

/** Where each tour step points (`data-tour` on the page). */
export type TourAnchor = "ticket" | "artifact" | "tools" | "stepbar" | "decide";
export interface TourStep { anchor: TourAnchor; title: string; body: string; illustration?: "label" }

export const TOUR_STEPS: readonly TourStep[] = [
  { anchor: "ticket", title: "Start with the report", body: "A user sent this in. Read the ticket, then the message below." },
  { anchor: "artifact", title: "Click any part to mark it", body: "Senders, links, logos, buttons and header lines can all be clicked. Try one now." },
  { anchor: "artifact", title: "Say what it shows", body: "Give a part up to three labels, or mark it Checked: benign with a reason. Both count.", illustration: "label" },
  { anchor: "tools", title: "Check with tools", body: "Headers, links, domains and logs. Use them to back up your marks." },
  { anchor: "stepbar", title: "Your progress stays here", body: "Your marks, verdict and actions stay in view. Click a step to go to it." },
  { anchor: "decide", title: "Decide when you are ready", body: "Choose Malicious, Spam or Legitimate, tick your actions, then close the case. You can still change your marks." },
];

/** Shown under the first and last tour cards. */
export const TOUR_REPLAY_NOTE = "You can replay it from How it works.";
export const TOUR_SKIPPED_TOAST = "Tour skipped. You can replay it from How it works.";

/** The demo film, served from public/ (phishing-film/ renders it). */
export const DEMO_FILM = {
  src: "/phishing/how-it-works.mp4",
  captions: "/phishing/how-it-works.vtt",
  poster: "/phishing/how-it-works-poster.jpg",
} as const;

// ── Device storage. The "seen" flag is per device (Tal 2026-12-12): no account field, no migration. ──
const KEY = "hts.phish.tour.v1";
export interface TourState { status?: "done" | "skipped"; at?: number; swept?: boolean }

/** Never call during render (hydration): read in an effect. Blocked storage reads as "never seen". */
export function readTour(): TourState {
  if (typeof window === "undefined") return {};
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(KEY) ?? "{}");
    return v && typeof v === "object" ? (v as TourState) : {};
  } catch { return {}; }
}
export function writeTour(patch: TourState): void {
  try { window.localStorage.setItem(KEY, JSON.stringify({ ...readTour(), ...patch })); } catch { /* blocked: the tour simply offers itself again */ }
}
/** Seen = finished or skipped once on this device, at any level. */
export const tourSeen = (s: TourState): boolean => s.status === "done" || s.status === "skipped";

// ── Session storage: the hover tag and the "Show clickable parts" toggle. ──
const HINTS = "hts.phish.markHints";
const PARTS = "hts.phish.showParts";
/** The hover tag "Mark this" shows for the first few hovers in a session, then never again. */
export const MARK_HINT_HOVERS = 5;
export function readHintCount(): number {
  try { return Number(window.sessionStorage.getItem(HINTS) ?? "0") || 0; } catch { return MARK_HINT_HOVERS; }
}
export function bumpHintCount(): number {
  const n = readHintCount() + 1;
  try { window.sessionStorage.setItem(HINTS, String(n)); } catch { /* ignore */ }
  return n;
}
export function readShowParts(): boolean {
  try { return window.sessionStorage.getItem(PARTS) === "1"; } catch { return false; }
}
export function writeShowParts(on: boolean): void {
  try { window.sessionStorage.setItem(PARTS, on ? "1" : "0"); } catch { /* ignore */ }
}

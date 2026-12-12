/**
 * The demo film's shot list (ONBOARDING-SPEC D2), drafted on a 65 s grid at 30 fps and then
 * stretched per narration segment so each spoken line fits (durations.json, scripts/voice.mjs). Shared by the composition and by
 * scripts/vtt.ts, so the burned-in captions and the VTT track are the same text at the same times.
 * Step names come from the app's own FLOW_STEPS, so the film says what the flow bar says.
 */
import { FLOW_STEPS } from "../../src/lib/phishing/tour";
import layoutJson from "./layout.json";
import durations from "./durations.json";
import narration from "./narration.json";

export const FPS = 30;
export const FADE = 12;

/** Narration segments on the 65 s draft grid: [start s, end s, line id]. Every boundary is a scene boundary. */
const SEG: [number, number, string][] = [[0, 5, "intro"], [5, 13, "read"], [13, 22, "parts"], [22, 30, "label"], [30, 36, "benign"], [36, 46, "tools"], [46, 57, "decide"], [57, 62, "debrief"], [62, 65, "end"]];
/** Before each line, and the least room after it. */
export const VOICE_LEAD = 0.35;
const VOICE_TAIL = 0.7;
const dur = durations as Record<string, number>;
const stretched = SEG.map(([a, b, id]) => {
  const voice = dur[`demo-${id}`];
  if (!voice) throw new Error(`no measured clip for demo-${id}: run scripts/voice.mjs`);
  return { a, b, id, voice, len: Math.max(b - a, VOICE_LEAD + voice + VOICE_TAIL) };
});
const starts: number[] = [];
stretched.reduce((t, g) => { starts.push(t); return t + g.len; }, 0);
const segOf = (sec: number) => Math.max(0, stretched.findIndex(g => sec >= g.a && sec < g.b) === -1 ? stretched.length - 1 : stretched.findIndex(g => sec >= g.a && sec < g.b));
/** Draft seconds to final frames. */
const T = (sec: number) => { const i = segOf(sec); const g = stretched[i]; return Math.round((starts[i] + ((sec - g.a) * g.len) / (g.b - g.a)) * FPS); };
/** How much the segment holding this draft second was stretched. */
const K = (sec: number) => { const g = stretched[segOf(sec)]; return g.len / (g.b - g.a); };
export const TOTAL = Math.round((starts[starts.length - 1] + stretched[stretched.length - 1].len) * FPS);
/** The spoken lines, placed: frame the clip starts, its length in frames, its text (also the VTT track). */
const lines = new Map((narration.demo as { id: string; text: string }[]).map(l => [l.id, l.text]));
export const VOICE = stretched.map((g, i) => ({ id: g.id, at: Math.round((starts[i] + VOICE_LEAD) * FPS), dur: Math.round(g.voice * FPS), text: lines.get(g.id) ?? "" }));

type Rect = [number, number, number, number];
const layout = layoutJson as unknown as Record<string, Record<string, Rect | null>>;
export const rectOf = (shot: string, name: string): Rect | null => layout[shot]?.[name] ?? null;

const step = (n: 1 | 2 | 3 | 4) => FLOW_STEPS[n - 1];
/** Draft scenes are written in seconds on the 65 s grid; SCENES converts them. */
const s = (sec: number) => sec;

export interface Beat {
  /** Frames from the scene start. */
  at: number;
  /** Rect in the shot's layout to point at. */
  target: string;
  click?: boolean;
}
export interface Scene {
  img: string;
  from: number;
  to: number;
  /** Rect the camera pushes in on, and how far (1 = no zoom). */
  focus?: string;
  zoom?: number;
  /** Rects outlined in turn: [name, from frame, to frame] relative to the scene. */
  highlights?: [string, number, number][];
  cursor?: Beat[];
  step?: 1 | 2 | 3 | 4;
}

const DRAFT: Scene[] = [
  { img: "list", from: 0, to: s(5), focus: "strip", zoom: 1.12, highlights: [["strip", 10, 95]], cursor: [{ at: 40, target: "strip" }, { at: 105, target: "start", click: true }] },
  { img: "case", from: s(5), to: s(13), step: 1, focus: "ticket", zoom: 1.1, highlights: [["ticket", 10, 120], ["artifact", 125, 240]] },
  { img: "parts", from: s(13), to: s(17.5), step: 2, focus: "artifact", zoom: 1.06, highlights: [["toggle", 8, 60]], cursor: [{ at: 25, target: "toggle", click: true }] },
  { img: "hover", from: s(17.5), to: s(22), step: 2, focus: "sender", zoom: 1.35, cursor: [{ at: 30, target: "sender" }] },
  { img: "picker", from: s(22), to: s(26), step: 2, focus: "picker", zoom: 1.3, highlights: [["search", 15, 70], ["option", 70, 120]], cursor: [{ at: 20, target: "search" }] },
  { img: "labeled", from: s(26), to: s(28), step: 2, focus: "picker", zoom: 1.3, highlights: [["chip", 5, 55]], cursor: [{ at: 40, target: "done", click: true }] },
  { img: "marked", from: s(28), to: s(30), step: 2, focus: "bar", zoom: 1.15, highlights: [["marks", 5, 60]] },
  { img: "benign", from: s(30), to: s(36), step: 2, focus: "picker", zoom: 1.25, highlights: [["part", 5, 50], ["tab", 50, 100], ["reason", 100, 175]], cursor: [{ at: 20, target: "part", click: true }, { at: 70, target: "tab", click: true }, { at: 120, target: "reason", click: true }] },
  { img: "headers", from: s(36), to: s(41), step: 3, focus: "panel", zoom: 1.2, highlights: [["tools", 10, 140]], cursor: [{ at: 40, target: "headersTab", click: true }] },
  { img: "domain", from: s(41), to: s(46), step: 3, focus: "whois", zoom: 1.3, highlights: [["input", 10, 60], ["whois", 65, 145]], cursor: [{ at: 25, target: "tab", click: true }, { at: 55, target: "lookup", click: true }] },
  { img: "sheet", from: s(46), to: s(50), step: 4, focus: "sheet", zoom: 1.08, highlights: [["decide", 5, 50]], cursor: [{ at: 15, target: "decide", click: true }] },
  { img: "decided", from: s(50), to: s(57), step: 4, focus: "sheet", zoom: 1.18, highlights: [["close", 120, 205]], cursor: [{ at: 140, target: "close", click: true }] },
  { img: "result", from: s(57), to: s(62), focus: "banner", zoom: 1.12, highlights: [["banner", 10, 140]] },
];
/** Draft scenes placed on the final timeline, with their in-scene beats stretched with their segment. */
export const SCENES: Scene[] = DRAFT.map(sc => {
  const k = K(sc.from);
  const m = (n: number) => Math.round(n * k);
  return {
    ...sc, from: T(sc.from), to: T(sc.to),
    highlights: sc.highlights?.map(([n, a, b]) => [n, m(a), m(b)] as [string, number, number]),
    cursor: sc.cursor?.map(c => ({ ...c, at: m(c.at) })),
  };
});
export const END_FROM = T(62);

export interface Caption { from: number; to: number; lines: [string, string?] }
export const CAPTIONS: Caption[] = [
  { from: T(0), to: T(5), lines: ["How a phishing investigation works", "A walk through the practice case."] },
  { from: T(5), to: T(13), lines: [`1. ${step(1).name}`, "Then read the message it is about."] },
  { from: T(13), to: T(22), lines: [`2. ${step(2).name}`, "Every part of the message can be clicked."] },
  { from: T(22), to: T(30), lines: [`2. ${step(2).name}`, "Say what a part shows: up to three labels."] },
  { from: T(30), to: T(36), lines: [`2. ${step(2).name}`, "Checked it and it is fine? Say why."] },
  { from: T(36), to: T(46), lines: [`3. ${step(3).name}`, step(3).line] },
  { from: T(46), to: T(57), lines: [`4. ${step(4).name}`, step(4).line] },
  { from: T(57), to: T(62), lines: ["Then read your debrief", "Every case ends with a full debrief."] },
  { from: T(62), to: TOTAL, lines: ["Your turn", "Open the practice case."] },
];

/** For the VTT track. */
export const stepName = (n: 1 | 2 | 3 | 4) => step(n).name;

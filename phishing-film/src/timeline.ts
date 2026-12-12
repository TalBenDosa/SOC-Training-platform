/**
 * The demo film's shot list (ONBOARDING-SPEC D2), 65 s at 30 fps. Shared by the composition and by
 * scripts/vtt.ts, so the burned-in captions and the VTT track are the same text at the same times.
 * Step names come from the app's own FLOW_STEPS, so the film says what the flow bar says.
 */
import { FLOW_STEPS } from "../../src/lib/phishing/tour";
import layoutJson from "./layout.json";

export const FPS = 30;
export const TOTAL = 65 * FPS;
export const FADE = 12;

type Rect = [number, number, number, number];
const layout = layoutJson as unknown as Record<string, Record<string, Rect | null>>;
export const rectOf = (shot: string, name: string): Rect | null => layout[shot]?.[name] ?? null;

const step = (n: 1 | 2 | 3 | 4) => FLOW_STEPS[n - 1];
const s = (sec: number) => Math.round(sec * FPS);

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

export const SCENES: Scene[] = [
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
/** The last 3 s: the end card. */
export const END_FROM = s(62);

export interface Caption { from: number; to: number; lines: [string, string?] }
export const CAPTIONS: Caption[] = [
  { from: 0, to: s(5), lines: ["How a phishing investigation works", "A walk through the practice case."] },
  { from: s(5), to: s(13), lines: [`1. ${step(1).name}`, "Then read the message it is about."] },
  { from: s(13), to: s(22), lines: [`2. ${step(2).name}`, "Every part of the message can be clicked."] },
  { from: s(22), to: s(30), lines: [`2. ${step(2).name}`, "Say what a part shows: up to three labels."] },
  { from: s(30), to: s(36), lines: [`2. ${step(2).name}`, "Checked it and it is fine? Say why."] },
  { from: s(36), to: s(46), lines: [`3. ${step(3).name}`, step(3).line] },
  { from: s(46), to: s(57), lines: [`4. ${step(4).name}`, step(4).line] },
  { from: s(57), to: s(62), lines: ["Then read your debrief", "Every case ends with a full debrief."] },
  { from: s(62), to: TOTAL, lines: ["Ready?", "Open your first case."] },
];

/** For the VTT track. */
export const stepName = (n: 1 | 2 | 3 | 4) => step(n).name;

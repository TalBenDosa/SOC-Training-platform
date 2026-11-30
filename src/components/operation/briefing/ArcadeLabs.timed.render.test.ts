// Learner report (Microsoft 365 Security, task 1): the timed game "starts right away, no time
// to read the instructions" and "runs fairly fast". A timed game must wait for Start (or a
// no-clock choice), and a falling card must never fall faster than it can be read.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { InterceptLab, readingSeconds } from "./ArcadeLabs";
import { MICROSOFT_365_SECURITY } from "@/lib/rooms/experience/microsoft365Security";
import type { BriefingLab } from "@/lib/rooms/experience";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

type Intercept = Extract<BriefingLab, { kind: "intercept" }>;
const lab = MICROSOFT_365_SECURITY.briefings!["m365-sec-r1"][0] as Intercept;

let container: HTMLDivElement;
let root: Root;
beforeEach(() => {
  vi.useFakeTimers();
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.useRealTimers();
});

const render = () => act(() => { root.render(React.createElement(InterceptLab, { lab, onDone: () => {} })); });
const button = (t: string) => [...container.querySelectorAll("button")].find(b => b.textContent?.trim() === t);
const wait = (ms: number) => act(() => { vi.advanceTimersByTime(ms); });

describe("timed games wait for the learner", () => {
  it("the M365 reading still opens with a timed intercept game", () => {
    expect(lab.kind).toBe("intercept");
  });

  it("shows a ready card, and no card falls before Start", () => {
    render();
    expect(container.textContent).toContain("This round is timed");
    expect(button(lab.blockLabel!)).toBeUndefined();
    wait(60_000);
    expect(container.textContent).toContain("This round is timed");
    expect(container.textContent).not.toContain("It got through");
  });

  it("Start begins the timed round", () => {
    render();
    act(() => { button("Start")!.click(); });
    expect(button(lab.blockLabel!)).toBeDefined();
    expect(container.textContent).not.toContain("This round is timed");
  });

  it("Play without the clock never lets a card fall on its own", () => {
    render();
    act(() => { button("Play without the clock")!.click(); });
    wait(120_000);
    expect(button(lab.blockLabel!)).toBeDefined();
    expect(container.querySelector("[role=status]")).toBeNull();
  });
});

describe("reading floor", () => {
  it("gives three seconds to decide plus time to read at 150 words a minute", () => {
    expect(readingSeconds("one two three four five")).toBe(5);
    expect(readingSeconds("")).toBe(3);
  });

  it("covers the densest M365 card with more time than the old fastest pace", () => {
    const longest = Math.max(...lab.items.map(it => readingSeconds(`${it.text} ${it.sub ?? ""}`)));
    const oldFastest = (lab.seconds ?? 10) * (1 - ((lab.items.length - 1) / lab.items.length) * 0.34);
    expect(longest).toBeGreaterThan(oldFastest);
  });
});

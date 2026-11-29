// Learner report (Anatomy of a Log Entry, task 15): "Start the challenge can't be clicked".
// The drill gate was greyed out with no reason beside it. While it is locked the drill must
// say what unlocks it and offer a skip next to the button; finishing the lab unlocks it.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { Drill } from "./Drill";
import { LOG_ENTRY_ANATOMY } from "@/lib/rooms/experience/logEntryAnatomy";
import type { BriefingLab } from "@/lib/rooms/experience";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const labs = LOG_ENTRY_ANATOMY.briefings!["loganat-la1"] as BriefingLab[];

let container: HTMLDivElement;
let root: Root;
beforeEach(() => {
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

const render = () =>
  act(() => { root.render(React.createElement(Drill, { labs, skip: false } as React.ComponentProps<typeof Drill>, React.createElement("p", null, "GRADED TASK"))); });
const startButton = () =>
  [...container.querySelectorAll("button")].find(b => b.textContent?.includes("Start the challenge"));
const buttonByText = (t: string) => [...container.querySelectorAll("button")].find(b => b.textContent?.trim() === t);

describe("Drill gate", () => {
  it("the Zeek task still has a drill in front of it", () => {
    expect(labs?.length).toBeGreaterThan(0);
    expect(labs[0].kind).toBe("anatomy");
  });

  it("explains why Start the challenge is locked and offers a skip beside it", () => {
    render();
    const btn = startButton()!;
    expect(btn.disabled).toBe(true);
    const reasonId = btn.getAttribute("aria-describedby");
    expect(reasonId).toBeTruthy();
    const reason = container.querySelector(`#${reasonId}`)!;
    expect(reason.textContent).toContain("Unlocks when every marked field is decoded");
    act(() => { buttonByText("Skip the drill")!.click(); });
    expect(container.textContent).toContain("GRADED TASK");
  });

  it("unlocks once every marked field is decoded", () => {
    render();
    const record = [...container.querySelectorAll("ul")].find(u => u.textContent?.includes("id.orig_h"))!;
    for (const b of [...record.querySelectorAll("button")]) act(() => { b.click(); });
    const btn = startButton()!;
    expect(btn.disabled).toBe(false);
    expect(container.textContent).not.toContain("Unlocks when");
    act(() => { btn.click(); });
    expect(container.textContent).toContain("GRADED TASK");
  });
});

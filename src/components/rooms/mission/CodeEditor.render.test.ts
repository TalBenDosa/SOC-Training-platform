// The mission code box in a DOM: what a learner presses and what ends up in the box. jsdom has
// no insertText, so these runs also cover the fallback that updates the value directly.
import { describe, it, expect, afterEach } from "vitest";
import React, { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { CodeEditor } from "./CodeEditor";
import { hydrate } from "@/lib/missions/kqlCompare";
import { getDataset } from "@/lib/missions/datasets";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

let root: Root | null = null;
let el: HTMLDivElement | null = null;
afterEach(() => { act(() => root?.unmount()); el?.remove(); root = null; el = null; });

let current = "";
function Box({ start, language }: { start: string; language: "kql" | "sigma" }) {
  const [v, setV] = useState(start);
  current = v;
  const ds = getDataset("clear-sky")!.visible;
  return React.createElement(CodeEditor, {
    value: v, onChange: setV, language, label: "code",
    tables: language === "kql" ? hydrate(ds) : undefined, now: ds.now, fields: ["Image", "CommandLine"],
  });
}

function mount(start: string, language: "kql" | "sigma" = "kql") {
  el = document.createElement("div"); document.body.appendChild(el); root = createRoot(el);
  act(() => { root!.render(React.createElement(Box, { start, language })); });
  return el.querySelector("textarea")!;
}
function key(t: HTMLTextAreaElement, k: string, opts: KeyboardEventInit = {}) {
  act(() => { t.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true, ...opts })); });
}

describe("mission code editor", () => {
  it("Tab over a multi-line selection indents the lines instead of deleting them; Shift+Tab undoes it", () => {
    const t = mount("SigninLogs\n| where A\n| project B");
    t.focus(); t.setSelectionRange(0, t.value.length);
    key(t, "Tab");
    expect(current).toBe("  SigninLogs\n  | where A\n  | project B");
    t.setSelectionRange(0, current.length);
    key(t, "Tab", { shiftKey: true });
    expect(current).toBe("SigninLogs\n| where A\n| project B");
  });

  it("a paste with curly quotes and a non-breaking space goes in clean, with a note", () => {
    const t = mount("");
    t.focus();
    const ev = new Event("paste", { bubbles: true, cancelable: true });
    Object.defineProperty(ev, "clipboardData", { value: { getData: () => "SigninLogs | where ResultType == “0”" } });
    act(() => { t.dispatchEvent(ev); });
    expect(current).toBe("SigninLogs | where ResultType == \"0\"");
    expect(el!.textContent).toMatch(/Replaced 2 curly quotes/);
  });

  it("line numbers cover every line, past the 22 that fit", () => {
    mount(Array.from({ length: 30 }, (_, i) => `// line ${i + 1}`).join("\n"));
    const gutter = el!.querySelector("[aria-hidden].w-9")!;
    expect(gutter.textContent).toContain("30");
  });

  it("Ctrl+Space lists the dataset's columns, and Enter puts the chosen one in", () => {
    const t = mount("SigninLogs | where Res");
    t.focus(); t.setSelectionRange(t.value.length, t.value.length);
    key(t, " ", { ctrlKey: true });
    const options = [...el!.querySelectorAll("[role=option]")].map(o => o.textContent);
    expect(options.some(o => o?.includes("ResultType"))).toBe(true);
    key(t, "Enter");
    expect(current).toMatch(/^SigninLogs \| where Result/);
  });

  it("Sigma suggests modifiers after a bar", () => {
    const t = mount("    Image|", "sigma");
    t.focus(); t.setSelectionRange(t.value.length, t.value.length);
    key(t, " ", { ctrlKey: true });
    const options = [...el!.querySelectorAll("[role=option]")].map(o => o.textContent);
    expect(options.some(o => o?.includes("endswith"))).toBe(true);
  });
});

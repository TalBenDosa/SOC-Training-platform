// The analysis workstation renders over a real image: it fetches the image once, boots,
// runs typed commands, completes paths with Tab, keeps history, and a chip types a command
// without running it.
import { describe, it, expect, vi, beforeAll, afterEach } from "vitest";
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { buildColdBastion } from "@/lib/missions/machines/coldBastion";
import { MachineBench } from "./MachineBench";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
const image = buildColdBastion();

beforeAll(() => {
  // Reduced motion: no boot delay in tests.
  Object.defineProperty(window, "matchMedia", { configurable: true, value: (q: string) => ({ matches: q.includes("reduce"), media: q, addEventListener() {}, removeEventListener() {} }) });
});

let root: Root | null = null;
let el: HTMLDivElement | null = null;
afterEach(() => { act(() => root?.unmount()); root = null; el?.remove(); el = null; vi.restoreAllMocks(); });

async function mount(suggestions?: string[]) {
  const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(JSON.stringify(image), { status: 200 }));
  el = document.createElement("div");
  document.body.appendChild(el);
  root = createRoot(el);
  await act(async () => { root!.render(React.createElement(MachineBench, { machineId: "cold-bastion", suggestions })); });
  await act(async () => { await new Promise(r => setTimeout(r, 0)); });
  return fetchSpy;
}

function input() { return el!.querySelector("input[aria-label='Command']") as HTMLInputElement; }
function type(text: string) {
  const i = input();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  act(() => { setter.call(i, text); i.dispatchEvent(new Event("input", { bubbles: true })); });
}
function key(k: string, extra: Partial<KeyboardEventInit> = {}) {
  act(() => { input().dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, ...extra })); });
}

describe("MachineBench", () => {
  it("boots, runs commands and keeps the session", async () => {
    const fetchSpy = await mount(["ls -la"]);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(el!.textContent).toContain("Analysis workstation · casebench");
    expect(el!.textContent).toContain("Case COLD BASTION");
    type("grep -c 'Failed password' var/log/auth.log");
    key("Enter");
    expect(el!.textContent).toContain("101");
    // history
    key("ArrowUp");
    expect(input().value).toBe("grep -c 'Failed password' var/log/auth.log");
    // Tab completes a path
    type("cat var/lo");
    key("Tab");
    expect(input().value).toBe("cat var/log/");
    // a chip types, it does not run
    const chip = [...el!.querySelectorAll("button")].find(b => b.textContent === "ls -la")!;
    act(() => chip.click());
    expect(input().value).toBe("ls -la");
    // Ctrl+L clears the screen
    key("l", { ctrlKey: true });
    expect([...el!.querySelectorAll("pre")].some(p => p.textContent === "101")).toBe(false);
  });

  it("the evidence tree puts a file path at the prompt", async () => {
    await mount();
    const readme = [...el!.querySelectorAll("button")].find(b => b.textContent === "README.txt");
    expect(readme).toBeTruthy();
    act(() => readme!.click());
    expect(input().value).toBe("README.txt");
  });
});

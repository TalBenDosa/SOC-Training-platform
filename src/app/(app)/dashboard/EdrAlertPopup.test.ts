import { describe, expect, it } from "vitest";
import { newEdrAlertIds } from "./EdrAlertPopup";

const row = (id: string, source: string, is_detection: boolean, hostname: string | null = "WS-01") =>
  ({ id, source, is_detection, hostname }) as never;

describe("newEdrAlertIds", () => {
  it("pops EDR and AV product alerts only, oldest first", () => {
    const rows = [
      row("a", "edr", true), row("b", "sysmon", true), row("c", "av", true),
      row("d", "edr", false), row("e", "windows_security", true), row("f", "edr", true, null),
    ];
    expect(newEdrAlertIds(rows, new Set())).toEqual(["a", "c"]);
  });
  it("never pops the same alert twice", () => {
    const rows = [row("a", "edr", true), row("c", "av", true)];
    expect(newEdrAlertIds(rows, new Set(["a"]))).toEqual(["c"]);
  });
});

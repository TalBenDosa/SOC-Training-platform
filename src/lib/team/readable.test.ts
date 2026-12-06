import { describe, expect, it } from "vitest";
import { readableText, readableOr } from "./readable";

describe("readableText", () => {
  it("rejects keyboard mash", () => {
    for (const t of ["sfdf", "asdasd", "asdasdasfdfd", "asdf qwer", "xxxx", "", "LT-DEV-0931"]) expect(readableText(t), t).toBe(false);
  });
  it("accepts real phrases", () => {
    for (const t of ["Suspicious PowerShell on LT-DEV-0931", "powershell.exe beacons to 198.51.100.23", "Phishing link clicked", "TeamViewer session from unknown relay"]) expect(readableText(t), t).toBe(true);
  });
  it("falls back to the alert title", () => { expect(readableOr("sfdf", "Encoded PowerShell")).toBe("Encoded PowerShell"); });
});

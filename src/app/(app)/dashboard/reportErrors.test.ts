// CODE-111: a failed submission shows the server's own words alone when it gave them, "kept below" once; only a
// failure with no words from the server gets the "Couldn't grade the report" line.
import { describe, it, expect } from "vitest";
import { reportErrorFrom, reportErrorText } from "./reportErrors";

const answer = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const kept = (s: string) => (s.match(/kept below/gi) ?? []).length;

describe("report form errors (CODE-111)", () => {
  it("a report that passed but could not be saved reads as the server said it", async () => {
    const t = reportErrorText(await reportErrorFrom(answer(503, { error: "Your report passed but could not be saved. Submit it again (your report is kept below)." })));
    expect(t).toBe("Your report passed but could not be saved. Submit it again (your report is kept below).");
    expect(t).not.toMatch(/Couldn't grade/);
    expect(kept(t)).toBe(1);
  });
  it("a lapsed sign-in or an ended training: the server's words, with 'kept below' once", async () => {
    for (const [s, msg] of [[401, "Your sign-in expired. Sign in again to file this report (your report is kept below)."], [410, "This training has ended. Start a new training to file reports."]] as const) {
      const t = reportErrorText(await reportErrorFrom(answer(s, { error: msg })));
      expect(t.startsWith(msg)).toBe(true);
      expect(kept(t)).toBe(1);
      expect(t).not.toMatch(/Couldn't grade/);
    }
  });
  it("no answer, or an answer without words: the generic line", async () => {
    const offline = reportErrorText(new TypeError("Failed to fetch"));
    expect(offline).toMatch(/^Couldn't grade the report - /);
    expect(kept(offline)).toBe(1);
    const html = reportErrorText(await reportErrorFrom(new Response("<html>", { status: 502 })));
    expect(html).toMatch(/^Couldn't grade the report - /);
  });
});

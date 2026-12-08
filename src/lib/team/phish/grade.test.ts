import { describe, it, expect } from "vitest";
import { EMPTY_WORKSHEET, gradePhishDecision, gradeWorksheet, modelDecision, phishLibrary, type PhishSample, type PhishVerdict } from "./library";

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const byId = (id: string, c = "nexacorp") => phishLibrary(c).find(s => s.id === id)!;
const model = (s: PhishSample) => ({ verdict: s.verdict, actions: s.answer.actions, ...modelDecision(s) });
/** The checks a thorough analyst runs: the required ones plus every check the key cites. */
const thorough = (s: PhishSample) => [...new Set([...s.investigation.required, ...s.answer.evidence.refs.filter(r => !r.startsWith("ws:"))])] as PhishSample["investigation"]["required"];

describe("evidence-backed grading", () => {
  it("the model answer scores 100 and is confirmed, on every sample of every company", () => {
    for (const c of COMPANIES) for (const s of phishLibrary(c)) {
      const g = gradePhishDecision(s, model(s), thorough(s));
      expect(g.rows.every(r => r.right), `${c} ${s.id} ${JSON.stringify(g.rows.filter(r => !r.right))}`).toBe(true);
      expect(g.status, `${c} ${s.id}`).toBe("confirmed");
      expect(g.score, `${c} ${s.id}`).toBe(100);
    }
  });

  it("a right verdict without supporting identifiers is a guess, scored as partial", () => {
    const s = byId("p01-it-lure");
    const g = gradePhishDecision(s, { ...model(s), evidence: [] });
    expect(g.status).toBe("guess");
    expect(g.score).toBe(75);
    // citing only things that are not the sample's key evidence does not help
    expect(gradePhishDecision(s, { ...model(s), evidence: ["ws:dmarcPolicy", "trace"] }).status).toBe("guess");
    // a wrong verdict is wrong whatever it cites
    const w = gradePhishDecision(s, { ...model(s), verdict: "legitimate" });
    expect(w.status).toBe("wrong");
    expect(w.score).toBe(60);
  });

  it("a citation counts only when it is real: a worksheet field filled right, a check really run", () => {
    const s = byId("p13-cloak");
    const m = model(s);
    // the sandbox and the proxy log are cited but never run: no proof
    expect(gradePhishDecision(s, { ...m, evidence: ["sbx:l1", "clicks"] }, ["link:l1"]).status).toBe("guess");
    expect(gradePhishDecision(s, { ...m, evidence: ["sbx:l1", "clicks"] }, ["link:l1", "sbx:l1", "clicks"]).status).toBe("confirmed");
    // a worksheet field cited but filled wrong does not count
    const f = byId("p02-vendor-bank");
    const fm = model(f);
    expect(gradePhishDecision(f, { ...fm, evidence: ["ws:fromDomain", "ws:failed"] }).status).toBe("confirmed");
    expect(gradePhishDecision(f, { ...fm, worksheet: { ...fm.worksheet, fromDomain: "brightlinelogistics.com" }, evidence: ["ws:fromDomain", "ws:failed"] }).status).toBe("guess");
  });

  it("the worksheet is graded field by field", () => {
    const s = byId("b15-esp-spf");
    const t = s.answer.worksheet;
    expect(t.spfAuthorised).toBe("no");
    expect(t.dkimAligned).toBe("yes");
    expect(t.spfAligned).toBe("yes");
    const rows = gradeWorksheet(s, { ...modelDecision(s).worksheet, spfAuthorised: "yes", sendingIp: `[${t.sendingIp}]`, fromDomain: `news@${t.fromDomain}` });
    expect(rows.find(r => r.field === "spfAuthorised")?.right).toBe(false);
    expect(rows.find(r => r.field === "sendingIp")?.right).toBe(true);
    expect(rows.find(r => r.field === "fromDomain")?.right).toBe(true);
    expect(rows.filter(r => r.right)).toHaveLength(8);
    // blank is never right
    expect(gradeWorksheet(s, EMPTY_WORKSHEET).filter(r => r.right)).toHaveLength(0);
    // each wrong field costs 25/9 points
    const full = gradePhishDecision(s, model(s)).score;
    const one = gradePhishDecision(s, { ...model(s), worksheet: { ...model(s).worksheet, dmarcPolicy: "reject" } }).score;
    expect(full - one).toBe(3);
  });

  it("which control failed: required ones must be there, extras only from the allowed list, none only when nothing failed", () => {
    const passAll = byId("p03-partner-share");      // everything authenticates
    const row = (s: PhishSample, failed: string[]) => gradeWorksheet(s, { ...modelDecision(s).worksheet, failed: failed as never }).find(r => r.field === "failed")!.right;
    expect(row(passAll, ["none"])).toBe(true);
    expect(row(passAll, ["spf"])).toBe(false);
    expect(row(passAll, [])).toBe(false);
    const qr = byId("p04-qr");                        // DKIM broke, DMARC failed; display name and domain age are fine to add
    expect(row(qr, ["dkim", "dmarc_alignment"])).toBe(true);
    expect(row(qr, ["dkim", "dmarc_alignment", "display_name"])).toBe(true);
    expect(row(qr, ["dkim"])).toBe(false);
    expect(row(qr, ["dkim", "dmarc_alignment", "spf"])).toBe(false);
    expect(row(qr, ["none"])).toBe(false);
    const honest = byId("b15-esp-spf");                // SPF failed honestly
    expect(row(honest, ["spf"])).toBe(true);
    expect(row(honest, ["none"])).toBe(false);
  });

  it("response and investigation still count", () => {
    const s = byId("p01-it-lure");
    expect(gradePhishDecision(s, model(s), []).score).toBe(85);   // the worksheet citations still confirm it
    expect(gradePhishDecision(s, { ...model(s), actions: [] }).score).toBe(80);
    const v: PhishVerdict = "spam";
    expect(gradePhishDecision(s, { verdict: v, actions: [] }, []).score).toBe(0);
  });
});

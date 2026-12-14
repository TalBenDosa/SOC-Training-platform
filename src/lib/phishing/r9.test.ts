/**
 * Round 9 (Tal 2026-12-14): the paste-and-run twin of portal-check-page. The look twins stay
 * indistinguishable on the first screen (G63), the new label and action exist and are wired, the tools
 * carry the deciding rows, and a "same look, so the same verdict" answer fails.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkR10Twins, LOOK_TWINS } from "../../../scripts/phish-gate-r10";
import { PHISH_CASES } from "./cases";
import { clientCase } from "./clientCase";
import { gradePhish } from "./grade";
import { caseGlossary } from "./guidance";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, actionOffered, specAction, type PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;
const TWIN = "guest-photos-page";
const GENUINE = "portal-check-page";

describe("look twins (G63)", () => {
  it("the twin gate reports nothing on the shipped set", () => {
    const out: string[] = [];
    checkR10Twins(PHISH_CASES, keys, (code, id, m) => out.push(`${code} ${id} ${m}`));
    expect(out).toEqual([]);
  });
  it("the gate catches a twin whose first screen drifts", () => {
    const drift = PHISH_CASES.map(c => {
      if (c.id !== TWIN || c.artifact.kind !== "web") return c;
      const body = c.artifact.body.map(b => (b.t === "banner" ? { ...b, text: "Verify you are human" } : b));
      return { ...c, artifact: { ...c.artifact, body } };
    });
    const out: string[] = [];
    checkR10Twins(drift, keys, (code, id, m) => out.push(`${code} ${id} ${m}`));
    expect(out.some(m => m.startsWith("G63 guest-photos-page block 3"))).toBe(true);
  });
  it("the pair is declared once, genuine first", () => {
    expect(LOOK_TWINS.map(t => t.pair)).toContainEqual([GENUINE, TWIN]);
    expect(keys.get(GENUINE)!.verdict).toBe("legitimate");
    expect(keys.get(TWIN)!.verdict).toBe("malicious");
  });
  it("the shipped twin names no verdict and no technique", () => {
    const shipped = JSON.stringify(clientCase(caseOf(TWIN)));
    expect(shipped).not.toMatch(/clickfix|click-fix|malicious|phish|attacker|fake/i);
    expect(`${caseOf(TWIN).id} ${caseOf(TWIN).title}`).not.toMatch(/fix|paste|run|clip/i);
  });
});

describe("the tools decide", () => {
  it("the endpoint shows the Run box value and mshta started by explorer.exe; the genuine twin shows neither", () => {
    const rows = caseOf(TWIN).tools.endpointEvents!.rows;
    expect(rows.some(r => r.kind === "registry" && /RunMRU$/.test(r.registryKey ?? "") && /^mshta https:\/\/\S+ # .*\\1$/.test(r.registryValueData ?? ""))).toBe(true);
    expect(rows.some(r => r.kind === "process" && r.process === "mshta.exe" && r.parent === "explorer.exe")).toBe(true);
    const genuine = caseOf(GENUINE).tools.endpointEvents!.rows;
    expect(genuine.some(r => /mshta|powershell/i.test(`${r.process} ${r.commandLine}`))).toBe(false);
  });
  it("the proxy shows the follow-on fetch by a client that is not the browser", () => {
    const rows = caseOf(TWIN).tools.proxyLogs!;
    expect(rows.some(r => /MSIE 7\.0/.test(r.userAgent ?? "") && r.method === "GET")).toBe(true);
  });
  it("wave R: the two sources are the same loader; the sandbox, not the source, shows the clipboard write", () => {
    const src = (id: string) => { const c = caseOf(id); const a = c.artifact; if (a.kind !== "web") return ""; const host = new URL(a.url).host; return a.source.split(host).join("<HOST>").replace(/\b[0-9a-f]{16}\b/g, "<RID>").replace(/at \d\d:\d\d/, "at <T>"); };
    expect(src(TWIN)).toBe(src(GENUINE));
    expect(src(TWIN)).not.toMatch(/clipboard|onclick|addEventListener|<form/i);
    const note = (id: string) => caseOf(id).tools.urls.map(u => u.screenshotNote ?? "").join(" ");
    expect(note(TWIN)).toMatch(/navigator\.clipboard 1/);
    expect(note(GENUINE)).toMatch(/navigator\.clipboard 0/);
    // Both pages load their check scripts from their own host, and the scripts are readable in the URLs tool.
    for (const id of [TWIN, GENUINE]) for (const f of ["orchestrate.js", "widget.js"]) {
      const u = caseOf(id).tools.urls.find(x => x.url.endsWith(`/.vq/challenge/v3/${f}`));
      expect(u?.screenshotNote, `${id} ${f}`).toMatch(/'clipboard' 0/);
    }
  });
  it("the copied command is short and display-only (no encoding, no download cradle in it)", () => {
    // Wave O: the page fetches the text at click time, so the command is read from the sandbox's clipboard line.
    const note = caseOf(TWIN).tools.urls.map(u => u.screenshotNote ?? "").join(" ");
    const cmd = /Clipboard at the end of the session: '([^']+)'/.exec(note)?.[1] ?? "";
    expect(cmd.length).toBeGreaterThan(0);
    expect(cmd.length).toBeLessThan(100);
    expect(cmd).not.toMatch(/-enc|frombase64|iex|invoke-expression|downloadstring/i);
  });
  it("the key terms are defined in the case", () => {
    const shown = new Set(caseGlossary(caseOf(TWIN)).map(g => g.term));
    for (const t of keys.get(TWIN)!.keyTerms ?? []) expect(shown.has(t), t).toBe(true);
    expect(shown.has("Clipboard calls (navigator.clipboard, execCommand)")).toBe(true);
  });
});

describe("label, action and grading", () => {
  it("paste_and_run and hunt_pasted_command exist for email and web", () => {
    expect(INDICATOR_TYPES.paste_and_run.channels).toEqual(["email", "web"]);
    expect(actionOffered("hunt_pasted_command", "web")).toBe(true);
    expect(actionOffered("hunt_pasted_command", "sms")).toBe(false);
    expect(RESPONSE_ACTIONS.hunt_pasted_command.does).toMatch(/RunMRU/);
  });
  it("the twin requires paste_and_run as a deciding indicator and the hunt as an action", () => {
    const k = keys.get(TWIN)!;
    const ind = k.indicators.find(i => i.type === "paste_and_run");
    expect(ind?.weight).toBe("required");
    expect(ind?.decides).toBe(true);
    expect(k.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction)).toContain("hunt_pasted_command");
    expect(k.actions.wrong).toContain("close_tune_detection");
  });
  it("judging the twin by its look fails; reading the endpoint passes", () => {
    const k = keys.get(TWIN)!;
    const byLook = gradePhish(k, { verdict: "legitimate", flags: [], actions: ["notify_user"] }, "advanced");
    expect(byLook.score).toBeLessThan(20);
    const byTools = gradePhish(k, { verdict: "malicious", flags: [{ spot: "e20", type: "paste_and_run" }, { spot: "w1", type: "new_domain" }], actions: [] }, "advanced");
    expect(byTools.score).toBeGreaterThan(byLook.score);
    expect(byTools.flags.find(f => f.spot === "e20")?.outcome).toBe("hit");
  });
  it("flagging the shared button as paste_and_run earns nothing on either twin", () => {
    for (const id of [GENUINE, TWIN]) {
      const r = gradePhish(keys.get(id)!, { verdict: keys.get(id)!.verdict, flags: [{ spot: "s5", type: "paste_and_run" }], actions: [] }, "advanced");
      expect(r.flags.find(f => f.spot === "s5")?.outcome, id).not.toBe("hit");
    }
  });
});

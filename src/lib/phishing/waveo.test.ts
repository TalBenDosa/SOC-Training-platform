/**
 * Wave O (round 9 playtest fix list, 2026-12-14): what the Decide panel says is what the grader does.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkR11Bytes, checkR11Directory, checkR11Hosts, checkR11ProxyMode, checkR11Scope } from "../../../scripts/phish-gate-r11";
import { PHISH_CASES } from "./cases";
import { scopeCandidates } from "./collect";
import { AUTH_FIELDS, gradePhish, GRADING_RULES, SCOPE_KINDS } from "./grade";
import { AUTH_MEANING, caseGlossary, PHISH_GLOSSARY, PROXY_HELP } from "./guidance";
import { ACTION_WHEN, INDICATOR_TYPES, specAction, type PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;

describe("wave O gates hold on every shipped case", () => {
  it("G64-G68 report nothing", () => {
    const out: string[] = [];
    const rep = (code: string, id: string, m: string) => out.push(`${id} [${code}] ${m}`);
    for (const c of PHISH_CASES) {
      checkR11Hosts(c, rep); checkR11Bytes(c, rep); checkR11ProxyMode(c, rep); checkR11Directory(c, rep);
      const k = keys.get(c.id); if (k) checkR11Scope(c, k, rep);
    }
    expect(out).toEqual([]);
  });
});

describe("item 1: the copied command is not in the page source", () => {
  const c = caseOf("guest-photos-page");
  const src = c.artifact.kind === "web" ? c.artifact.source ?? "" : "";
  it("the page is a loader with no command and no encoding recipe (wave R: the click handler sits in widget.js)", () => {
    expect(src).toMatch(/\/\.vq\/challenge\/v3\/widget\.js/);
    expect(src).not.toMatch(/mshta|powershell|clipboard|fromCharCode|atob|base64|\\x[0-9a-f]{2}/i);
    const widget = c.tools.urls.find(u => u.url.endsWith("/widget.js"))?.screenshotNote ?? "";
    expect(widget).not.toMatch(/mshta|powershell/i);
  });
  it("the sandbox still shows the clipboard text and the one request the click sent", () => {
    const notes = c.tools.urls.map(u => u.screenshotNote ?? "").join(" ");
    expect(notes).toMatch(/Clipboard at the end of the session: 'mshta /);
    expect(notes).toMatch(/fetch 1/);
  });
  it("the reservation number is not offered as a host", () => {
    expect(scopeCandidates(c).hosts).not.toContain("TS-7305-2281");
    expect(scopeCandidates(caseOf("meeting-app-download")).hosts).not.toContain("SHA-256");
  });
});

describe("item 2: an account the attacker opened on a real platform has its own label", () => {
  it("the label exists next to the taken-over one, and the panel rule names both", () => {
    expect(INDICATOR_TYPES.attacker_account.family).toBe("Sender");
    expect(INDICATOR_TYPES.compromised_sender.label).toMatch(/taken over/);
    expect(GRADING_RULES.join(" ")).toMatch(/when no record shows which, either counts/);
  });
  it.each([
    ["guest-photos-page", "e35"], ["recruiter-message-link", "e14"], ["supply-agreement-envelope", "s1"], ["assistant-permissions-page", "s16"],
  ])("%s accepts the new label on %s, and where no record tells, the old one too", (id, spot) => {
    const k = keys.get(id)!;
    const lvl = caseOf(id).level;
    const g = (type: string) => gradePhish(k, { verdict: "malicious", flags: [{ spot, type: type as never }], actions: [] }, lvl);
    const ok = g("attacker_account").indicators.find(i => i.spots.includes(spot) && i.found);
    expect(ok?.typeCorrect, `${id} attacker_account`).toBe(true);
    // Wave R: guest-photos-page now shows the guest account's age, so only the label the record supports counts.
    if (id !== "assistant-permissions-page" && id !== "guest-photos-page") expect(g("compromised_sender").indicators.find(i => i.spots.includes(spot) && i.found)?.typeCorrect, `${id} compromised_sender`).toBe(true);
  });
});

describe("item 3: one scope rule", () => {
  it("the hosts help and the Aftermath rule say the same thing", () => {
    const hosts = SCOPE_KINDS.find(s => s.key === "hosts")!.help;
    const accounts = SCOPE_KINDS.find(s => s.key === "accounts")!.help;
    expect(hosts).not.toMatch(/a file that can run code was saved/);
    expect(hosts).toMatch(/saved and never started does not put the device in scope/);
    expect(accounts).toMatch(/neither does downloading a file/);
    expect(GRADING_RULES.join(" ")).toMatch(/saved and never started puts neither in scope/);
    expect(GRADING_RULES.join(" ")).toMatch(/downloading is opening, not doing what the message asked/);
  });
  it("the grader matches: a downloaded file that never ran is not in scope", () => {
    const k = keys.get("meeting-app-download")!;
    expect(k.scope?.hosts).toEqual([]);
    expect(k.scope?.accounts).toEqual([]);
  });
});

describe("item 4: actions that sound alike say when to pick each", () => {
  it("each pair has a line, and the lines name each other's case", () => {
    for (const a of ["reset_credentials", "reset_outside_account", "carrier_lock_line", "contact_actor_user", "notify_user"] as const)
      expect(ACTION_WHEN[a], a).toMatch(/^Pick this /);
    expect(ACTION_WHEN.reset_outside_account).toMatch(/carrier lock/);
    expect(ACTION_WHEN.notify_user).toMatch(/does not replace the call to someone who acted/);
  });
  it("the keys follow the lines: a carrier lock never also requires the outside reset, and a reporter who acted may get both calls", () => {
    for (const [id, k] of keys) {
      const req = k.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction);
      if (req.includes("carrier_lock_line")) expect(req, id).not.toContain("reset_outside_account");
      const wrong = k.actions.wrong ?? [];
      if (req.includes("contact_actor_user")) expect(wrong, id).not.toContain("notify_user");
      if (req.includes("notify_user")) expect(wrong, id).not.toContain("contact_actor_user");
    }
    const net = keys.get("network-message-page")!.actions.required.map(specAction);
    expect(net).toEqual(expect.arrayContaining(["contact_actor_user", "notify_user"]));
  });
});

describe("item 5: layered containment", () => {
  const req = (id: string) => keys.get(id)!.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction);
  const opt = (id: string) => keys.get(id)!.actions.required.filter(s => typeof s !== "string" && s.optional).map(specAction);
  it("after token or consent theft, revoking the grant is required and a password reset is accepted, not required", () => {
    for (const id of ["speakers-checkin-invite", "assistant-permissions-page"]) {
      expect(req(id), id).toContain("revoke_app_consent");
      expect(req(id), id).not.toContain("reset_credentials");
      expect(opt(id), id).toContain("reset_credentials");
    }
    expect(GRADING_RULES.join(" ")).toMatch(/a password reset is accepted but not required/);
  });
  it("after attack code ran under a user, the reset is required and changing the browser-saved secrets is accepted", () => {
    for (const id of ["voicemail-notification", "guest-photos-page"]) {
      expect(req(id), id).toContain("reset_credentials");
      expect(opt(id), id).toContain("rotate_browser_secrets");
    }
  });
  it("device code and app consent are two labels, and each case uses its own", () => {
    expect(INDICATOR_TYPES.device_code_consent.label).not.toMatch(/app/);
    expect(INDICATOR_TYPES.app_consent.label).toMatch(/consent screen/);
    expect(keys.get("assistant-permissions-page")!.indicators.some(i => i.type === "app_consent" && i.weight === "required")).toBe(true);
    expect(keys.get("speakers-checkin-invite")!.indicators.some(i => i.type === "device_code_consent")).toBe(true);
  });
});

describe("item 6: the staff directory is complete", () => {
  const dir = (id: string) => new Map((caseOf(id).tools.people ?? []).map(p => [p.user, p.role]));
  it("names the people the testers looked for", () => {
    expect([...dir("supplier-remittance-update").keys()]).toEqual(expect.arrayContaining(["s.abildgaard", "j.thybo"]));
    expect(dir("bank-device-text").size).toBeGreaterThan(0);
    expect(dir("contract-signature-request").get("t.mokoena")).toMatch(/Legal counsel/);
    expect(dir("network-message-page").get("i.haugen")).toBeTruthy();
    expect(dir("network-message-page").get("h.dahl")).toMatch(/mailbox removed/);
    expect(dir("meeting-app-download").get("a.sveinsdottir")).toMatch(/IT/);
    expect(dir("guest-photos-page").get("d.camacho")).toBeTruthy();
  });
  it("the gate flags a missing reporter", () => {
    const c = caseOf("parcel-address-text");
    const out: string[] = [];
    checkR11Directory({ ...c, tools: { ...c.tools, people: [{ user: "x.other", role: "Clerk" }] } }, (code, _id, m) => out.push(`${code} ${m}`));
    expect(out.join(" ")).toMatch(/G68 s\.dunphy/);
  });
});

describe("item 7: glossary and labels", () => {
  it("the wallet case defines okhttp and the device-management record at intermediate", () => {
    const terms = caseGlossary(caseOf("wallet-sign-in-notice")).map(t => t.term);
    expect(terms).toEqual(expect.arrayContaining(["okhttp", "Device management record (MDM)"]));
  });
  it("reply_to_mismatch says to check who owns the Reply-To domain", () => {
    expect(INDICATOR_TYPES.reply_to_mismatch.help).toMatch(/Check who owns the Reply-To domain/);
  });
  it("the beginner worksheet has an aligned example and says pass and not spam are not safe; ARC is hidden at beginner", () => {
    // Wave R: the aligned example is a worked Yes and a worked No.
    expect(AUTH_FIELDS.find(f => f.key === "spfAligned")!.plain).toMatch(/Example: .*: Yes .*: No/);
    expect(AUTH_FIELDS.find(f => f.key === "dkimAligned")!.plain).toMatch(/Example: .*: Yes\. .*: No/);
    expect(AUTH_MEANING.join(" ")).toMatch(/do not mean the message is safe/);
    for (const c of PHISH_CASES.filter(x => x.level === "beginner")) expect(caseGlossary(c).map(t => t.term), c.id).not.toContain("ARC");
    expect(AUTH_FIELDS.map(f => f.plain).join(" ")).not.toMatch(/RFC/);
  });
  it.each([["corporate-card-alert-text", "e19"], ["parcel-address-text", "e2"], ["line-transfer-text", "e14"]])(
    "%s accepts 'claims something our records show never happened' on %s", (id, spot) => {
      const r = gradePhish(keys.get(id)!, { verdict: "malicious", flags: [{ spot, type: "claim_contradicted" }], actions: [] }, caseOf(id).level);
      expect(r.indicators.find(i => i.spots.includes(spot) && i.found)?.typeCorrect).toBe(true);
    });
  it("wave P: the parcel text no longer carries the 'reply Y to activate' trick, and the glossary line about it is gone", () => {
    const c = caseOf("parcel-address-text");
    expect(JSON.stringify(c.artifact)).not.toMatch(/Reply Y/i);
    // The phone-behaviour line leaned toward a verdict (Tal 2026-12-14: the glossary must not decide).
    expect(PHISH_GLOSSARY.find(g => g.term === "Reply Y / reply STOP")!.def).not.toMatch(/inactive until you reply/);
  });
});

describe("item 8: records", () => {
  it("Okta session and policy rows name no app; MFA rows name the authenticator", () => {
    for (const id of ["sso-session-page", "staff-sign-in-address", "shared-file-viewer"]) {
      for (const r of caseOf(id).tools.signInLog?.rows ?? []) {
        expect(r.app, `${id} ${r.eventType}`).not.toBe("Okta Dashboard");
        // user.session.start has no AppInstance target; policy.evaluate_sign_on names the app only for an app sign-on policy.
        if (/^user\.session\.start/.test(r.eventType)) expect(r.app, `${id} ${r.spot}`).toBe("-");
      }
    }
  });
  it("meeting-app-download has the two zero-row hunts, and the key clears them as 'saved, never started'", () => {
    const recs = caseOf("meeting-app-download").tools.businessRecords ?? [];
    const proc = recs.find(r => r.spot === "e30")!, ev = recs.find(r => r.spot === "e31")!;
    expect(proc.title).toMatch(/DeviceProcessEvents .*msiexec\.exe/);
    expect(proc.fields.find(f => f.k === "Results")?.v).toBe("0 rows");
    expect(ev.title).toMatch(/SmartScreenUserOverride/);
    expect(ev.fields.find(f => f.k === "SmartScreenUserOverride")?.v).toBe("No rows");
    expect(keys.get("meeting-app-download")!.clears?.some(c => c.reason === "saved_not_run" && c.spots.includes("e30"))).toBe(true);
  });
  it("the 8 Dec device verification reuses her live browser session, as on 7 Dec", () => {
    const rows = caseOf("speakers-checkin-invite").tools.signInLog!.rows;
    const s = (spot: string) => rows.find(r => r.spot === spot)!.sessionId;
    expect(s("e23")).toBe(s("e15"));
    expect(s("e24")).toBe(s("e15"));
    expect(s("e13")).toBe(s("e6"));
    expect(rows.filter(r => /authorization_pending/.test(r.outcome))).toEqual([]);
  });
  it("the proxy help line says to check who sent a POST", () => {
    expect(PROXY_HELP).toMatch(/check who sent it and to which host/);
  });
});
